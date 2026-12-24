package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"wiremind/config"
	"wiremind/internal/observability"
	"wiremind/internal/store"
)

var flagJob string

var unmaskCmd = &cobra.Command{
	Use:   "unmask --job <job_id> <token>...",
	Short: "Show the real values behind masked tokens (terminal only)",
	Long: `Show the real values behind tokens such as ip-private-12928bea6ece.

It reads the database directly and records each lookup there. It runs only in a
terminal, so an AI client does not look tokens up by accident. Don't paste the
output into a chat with a cloud model.`,
	Args:         cobra.MinimumNArgs(1),
	SilenceUsage: true,
	RunE:         runUnmask,
}

func init() {
	unmaskCmd.Flags().StringVar(&flagJob, "job", "", "Job the tokens come from")
	unmaskCmd.Flags().StringVar(&flagConfig, "config", "config/config.yaml", "Path to config file")
	unmaskCmd.MarkFlagRequired("job")
	rootCmd.AddCommand(unmaskCmd)
}

func runUnmask(cmd *cobra.Command, args []string) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("unmask shows real evidence, so run it yourself in a terminal, without pipes")
	}
	observability.ConfigureDefaultLogger(os.Stderr, "json", "warn")

	cfg, err := config.Load(flagConfig)
	if err != nil {
		return err
	}
	db, err := store.NewPostgresStore(cfg.Postgres)
	if err != nil {
		return err
	}
	defer db.Close()

	tokens := cleanTokens(args)
	values, err := db.LookUpTokens(cmd.Context(), flagJob, tokens)
	if err != nil {
		return err
	}
	for _, token := range tokens {
		value, ok := values[token]
		if !ok {
			fmt.Printf("%s  not in this job\n", printable(token))
			continue
		}
		fmt.Printf("%s  %s\n", printable(token), printable(value))
	}
	return nil
}

// cleanTokens drops repeats, and the punctuation that comes along when tokens are
// copied from a sentence.
func cleanTokens(args []string) []string {
	var tokens []string
	for _, arg := range args {
		token := strings.Trim(arg, "`'\"*.,;:()[]")
		if token != "" && !slices.Contains(tokens, token) {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// printable quotes text that could change how the terminal shows it.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}
