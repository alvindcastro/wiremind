package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"wiremind/config"
	"wiremind/internal/apikey"
	"wiremind/internal/observability"
	"wiremind/internal/store"
)

var (
	flagKeyName    string
	flagKeyAllow   string
	flagKeyExpires string
)

var keysCmd = &cobra.Command{
	Use:   "keys",
	Short: "Create, list, and revoke API keys",
	Long: `Create, list, and revoke the keys that people and programs use for the API.

These commands need access to the database. No API endpoint creates keys.`,
}

var keysCreateCmd = &cobra.Command{
	Use:   "create --name <name> --allow <permissions>",
	Short: "Create a key and show it once",
	Long: `Create a key and show it once. Only a hash is stored, so a lost key can't be
recovered. Revoke it and create another.

Permissions, separated by commas. None includes another:
  masked  evidence with tokens in place of addresses and names, and MCP
  read    raw evidence, jobs, and findings
  write   submitting captures, saving findings, and delivery decisions
  admin   changing threat lists and settings, and live capture
  unmask  looking up the real value behind a token

Give an AI client "masked" and nothing else.`,
	Example: `  forensics keys create --name claude --allow masked
  forensics keys create --name sam --allow read,write,unmask --expires 30d`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runKeysCreate,
}

var keysListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List keys, newest first",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runKeysList,
}

var keysRevokeCmd = &cobra.Command{
	Use:          "revoke <name>",
	Short:        "Stop a key from working",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runKeysRevoke,
}

func init() {
	keysCmd.PersistentFlags().StringVar(&flagConfig, "config", "config/config.yaml", "Path to config file")
	keysCreateCmd.Flags().StringVar(&flagKeyName, "name", "", "Who or what will use the key. It appears in the log")
	keysCreateCmd.Flags().StringVar(&flagKeyAllow, "allow", "", "Permissions: "+apikey.Join(apikey.All))
	keysCreateCmd.Flags().StringVar(&flagKeyExpires, "expires", "90d", "Days until the key stops working, such as 30d, or never")
	keysCreateCmd.MarkFlagRequired("name")
	keysCreateCmd.MarkFlagRequired("allow")
	keysCmd.AddCommand(keysCreateCmd, keysListCmd, keysRevokeCmd)
	rootCmd.AddCommand(keysCmd)
}

func openStore() (*store.PostgresStore, error) {
	observability.ConfigureDefaultLogger(os.Stderr, "json", "warn")
	cfg, err := config.Load(flagConfig)
	if err != nil {
		return nil, err
	}
	return store.NewPostgresStore(cfg.Postgres)
}

func runKeysCreate(cmd *cobra.Command, args []string) error {
	allow, err := apikey.ParsePermissions(flagKeyAllow)
	if err != nil {
		return err
	}
	expires, err := parseExpiry(flagKeyExpires, time.Now().UTC())
	if err != nil {
		return err
	}
	db, err := openStore()
	if err != nil {
		return err
	}
	defer db.Close()

	key, err := db.CreateAPIKey(flagKeyName, allow, expires)
	if err != nil {
		return err
	}
	// Only the key goes to stdout, so it can be piped into a password manager.
	fmt.Println(key)
	fmt.Fprintf(os.Stderr, "\nThis is the only time the key for %s is shown. It allows: %s. Expires: %s.\n",
		flagKeyName, apikey.Join(allow), day(expires))
	if slices.Contains(allow, apikey.Masked) && len(allow) > 1 {
		fmt.Fprintln(os.Stderr, "It allows more than masked evidence, so don't give it to an AI client.")
	}
	return nil
}

func runKeysList(cmd *cobra.Command, args []string) error {
	db, err := openStore()
	if err != nil {
		return err
	}
	defer db.Close()
	keys, err := db.ListAPIKeys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Println("No keys yet. Create one with: forensics keys create --name <name> --allow <permissions>")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSTATUS\tALLOWS\tCREATED\tEXPIRES\tLAST USED\tID")
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.Name, k.Status(time.Now()), apikey.Join(k.Permissions),
			day(&k.CreatedAt), day(k.ExpiresAt), day(k.LastUsedAt), k.ID)
	}
	return w.Flush()
}

func runKeysRevoke(cmd *cobra.Command, args []string) error {
	db, err := openStore()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.RevokeAPIKey(args[0]); err != nil {
		return err
	}
	fmt.Printf("Revoked %s. It stops working on the next request.\n", args[0])
	return nil
}

func day(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.DateOnly)
}

// parseExpiry reads "30d" or "never". A nil time means never.
func parseExpiry(s string, now time.Time) (*time.Time, error) {
	if s == "never" {
		return nil, nil
	}
	number, isDays := strings.CutSuffix(s, "d")
	days, err := strconv.Atoi(number)
	if !isDays || err != nil || days < 1 || days > 3650 {
		return nil, errors.New("--expires must be a number of days up to 3650d, such as 30d, or never")
	}
	expires := now.AddDate(0, 0, days)
	return &expires, nil
}
