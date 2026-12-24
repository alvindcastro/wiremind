package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var flagJob, flagUnmaskURL string

var unmaskCmd = &cobra.Command{
	Use:   "unmask --job <job_id> <token>...",
	Short: "Show the real values behind masked tokens (terminal only)",
	Long: `Show the real values behind tokens such as ip-private-12928bea6ece.

By default it reads the database directly. With --api-url it asks the API instead, and
prompts for a key that allows "unmask". It never reads that key from a file or a
variable, because an AI client could find it there.

Each lookup is recorded. The command runs only in a terminal, so an AI client does not
look tokens up by accident. Don't paste the output into a chat with a cloud model.`,
	Args:         cobra.MinimumNArgs(1),
	SilenceUsage: true,
	RunE:         runUnmask,
}

func init() {
	unmaskCmd.Flags().StringVar(&flagJob, "job", "", "Job the tokens come from")
	unmaskCmd.Flags().StringVar(&flagConfig, "config", "config/config.yaml", "Path to config file")
	unmaskCmd.Flags().StringVar(&flagUnmaskURL, "api-url", "", "Ask this Wiremind API, such as http://127.0.0.1:8765, instead of the database")
	unmaskCmd.MarkFlagRequired("job")
	rootCmd.AddCommand(unmaskCmd)
}

func runUnmask(cmd *cobra.Command, args []string) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("unmask shows real evidence, so run it yourself in a terminal, without pipes")
	}
	tokens := cleanTokens(args)
	values, err := lookUp(cmd.Context(), tokens)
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

func lookUp(ctx context.Context, tokens []string) (map[string]string, error) {
	if flagUnmaskURL == "" {
		db, err := openStore()
		if err != nil {
			return nil, err
		}
		defer db.Close()
		return db.LookUpTokens(ctx, flagJob, tokens, "")
	}
	fmt.Fprint(os.Stderr, "API key: ")
	key, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return lookUpOverAPI(ctx, flagUnmaskURL, strings.TrimSpace(string(key)), flagJob, tokens)
}

func lookUpOverAPI(ctx context.Context, apiURL, key, jobID string, tokens []string) (map[string]string, error) {
	body, err := json.Marshal(map[string]any{"tokens": tokens})
	if err != nil {
		return nil, err
	}
	target := strings.TrimRight(apiURL, "/") + "/api/v1/jobs/" + url.PathEscape(jobID) + "/unmask"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout: time.Minute,
		// A redirect could send the key to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the Wiremind API did not answer: %w", err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Wiremind API answered %d: %s", resp.StatusCode, printable(strings.TrimSpace(string(answer))))
	}
	var result struct {
		Values map[string]string `json:"values"`
	}
	if err := json.Unmarshal(answer, &result); err != nil {
		return nil, fmt.Errorf("unexpected answer from the Wiremind API: %w", err)
	}
	return result.Values, nil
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
