# Evidence Masking

How Wiremind hides capture data before it reaches a cloud AI model, what the
model can still see, and how to change either safely.

> **Status, 2026-12-24:** the `/api/v1/masked/` endpoints mask everything they return,
> and the [MCP server](MCP_SERVER.md) reads only those. Every other API endpoint returns
> raw evidence.

## Why It Exists

An MCP client such as Claude Code sends tool results to its model provider.
Captures hold addresses, hostnames, URLs, cookies, and credentials. Those stay
here, and the model works on stand-ins.

Masking protects evidence from the **model provider**. It does not protect it from
people: anyone who can reach the API can read everything, because API keys are
optional until [M6](M6_PLAN.md) is finished. It also doesn't stop an AI client that has a shell from reading the raw
API or a PCAP itself. See [MCP_SERVER.md](MCP_SERVER.md).

## What The Model Sees

| Evidence | Masked form |
|---|---|
| IP address | `ip-private-12928bea6ece`. The label is `private`, `public`, `local`, or `multicast`. |
| Hostname | `host-9bb406755b1c.domain-af8e3742d745.online` |
| Name with no public ending, such as `dc1.corp` | `domain-…`, or `name-…` for a single word |
| URL | `url-…` |
| Flow ID | `flow-…`, because the real one contains both addresses |
| Flow source and destination | `ip_a` and `ip_b`, because the stored order says nothing about direction |
| User agent | A known client such as `curl` or `browser`, otherwise `other`, plus a `ua-…` token |
| Content type, HTTP method | The value if it is a common one, otherwise `other` |
| DNS answer | The matching address or name token. Free text such as TXT becomes `data-…`. |
| Threat match | Verdict, score, severity, country, and the kind of source |
| Finding | Type, agent, severity, confidence, technique, and masked evidence fields |

**Sent as they are:** ports, protocols, sizes, counts, times in UTC, TLS versions and
ciphers, DNS record types and response codes, beacon timing, entropy, and job IDs.

**Never sent:** HTTP headers, city and coordinates, network owner, feed names and
tags, capture file names, job error text, and the written description of a finding.

Lists inside one event stop at 30 entries, and `omitted` says how many were left out.

### What this costs

- The model can't tell that a name belongs to Microsoft, or that it looks randomly
  generated. It has to rely on Wiremind's findings for that.
- Port, size, and timing patterns remain. Someone who already has the same capture
  could match them up.

## How Tokens Work

- A token is a keyed hash (HMAC-SHA256) of the value, shortened to 12 hex digits.
  Without the key, nobody can test guesses against it. The masked endpoints refuse real
  addresses and names for the same reason.
- One value has one token throughout a job, so the model can follow a host from its
  DNS lookup to its flows.
- Different jobs give different tokens, so the provider can't follow a host from
  one capture to the next. Neither can you: compare real values across jobs, not
  tokens.
- Hosts under one registered domain share its `domain-…` part.

## The Key

- There is one key per database, in the `masking_keys` table. It is created the
  first time something asks for it, so the table can be empty.
- Everyone who uses the same database gets the same tokens. No key is stored on a
  laptop.
- No API endpoint reads or writes it. It is deliberately not in the `configs`
  table, because `PATCH /api/v1/config/pipeline` can write there.
- It is backed up with the database. If it is lost or replaced, new tokens won't
  match old ones. The evidence itself is not affected.

## Turning A Token Back

`Masker.Resolve` returns the real value for a token that the same `Masker` issued.
For a token from an earlier conversation, mask that job's evidence again first:
the same key and job always give the same tokens.

`forensics unmask` does this from a terminal. See [MCP_SERVER.md](MCP_SERVER.md). It must
stay like this:

- It is never an MCP tool, because a model could then undo the masking.
- With `--api-url` it calls `POST /api/v1/jobs/{id}/unmask`. That endpoint always needs a
  key with the `unmask` permission, even when keys are not required elsewhere. The command
  asks for the key each time and never reads it from a file or variable, where an AI client
  could find it.
- It records the job, token, time, and name of the key in `token_lookups` before it shows anything. If
  that fails, it shows nothing.
- It quotes text with control characters, because captured text can hold sequences that
  rewrite a terminal.

Without `--api-url` it reads the database directly, so anyone who can reach the database
can run it. Those lookups are recorded without a name.

## Changing What Gets Out

`internal/masking/views.go` lists every field that may leave. A new field in
`internal/models` stays private until someone adds it there.

To add a field:

1. Ask where the value comes from. If a packet, a file name, or a private feed can
   influence it, it needs a token or a fixed list of allowed values.
2. Add it to the masked type and set it with `m.IP`, `m.Name`, `m.Host`, or
   `m.token`.
3. Run `go test ./internal/masking`. `TestNoEvidenceTextLeavesUnmasked` plants a
   marker in every text field of every model and fails if one gets out.
4. If the value is safe as it is, add its path to `passthrough` in the test and say
   why. That list is the record of what we decided to reveal.

If you add a new model, add it to that test as well. It only checks the models it
is given.

## How It Was Checked

On the 2024 exercise capture (194 flows, 169 DNS events), 478 real values were
compared with the masked output. No address, full hostname, or URL appeared. Four
harmless strings did: the public ending `online`, `microsoft` and `text/plain` from
our allowed lists, and `data`, which is one of our own field names.

The same capture was then read through the MCP server: 120 tool calls covering every flow,
event, finding, and host. None of 866 real values appeared. The matches were ATT&CK
technique IDs, `online`, `microsoft`, and `text/plain`.
