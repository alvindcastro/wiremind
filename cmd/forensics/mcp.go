package main

import (
	"cmp"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"wiremind/internal/mcpserver"
	"wiremind/internal/observability"
)

var flagAPIURL string

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Serve masked, read-only evidence to an MCP client over stdin and stdout",
	Long: `Serve masked, read-only evidence to an MCP client such as Claude Code.

The client starts this command itself. It needs a running Wiremind API, but no
config file or database access. Set WIREMIND_API_KEY to a key that allows only "masked",
so that nothing on this path can read a real address or name.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMCP,
}

func init() {
	mcpCmd.Flags().StringVar(&flagAPIURL, "api-url", cmp.Or(os.Getenv("WIREMIND_API_URL"), "http://127.0.0.1:8765"),
		"Wiremind API address (or set WIREMIND_API_URL)")
	rootCmd.AddCommand(mcpCmd)
}

func runMCP(cmd *cobra.Command, args []string) error {
	// Stdout belongs to the protocol. A log line there would break the client.
	observability.ConfigureDefaultLogger(os.Stderr, "json", "info")

	server, err := mcpserver.New(flagAPIURL, strings.TrimSpace(os.Getenv("WIREMIND_API_KEY")))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
