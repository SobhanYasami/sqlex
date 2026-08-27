package detection

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/SobhanYasami/sqlex/internal/config"
	"github.com/SobhanYasami/sqlex/internal/inject"
	"github.com/SobhanYasami/sqlex/internal/oast"
	"github.com/SobhanYasami/sqlex/internal/request"
)

// oobVariant is one fired OOB payload awaiting a callback.
type oobVariant struct {
	label    string
	payload  oast.Payload
	domain   string
	rendered string
	prefix   string
	suffix   string
}

// checkOOB fires every applicable out-of-band vector with a unique DNS label,
// then waits once for a callback and maps it back to the payload that caused
// it. Firing the whole batch before waiting keeps the wall-clock cost at one
// timeout instead of one per payload.
//
// An OOB hit is the strongest evidence a report can carry: it proves the
// database server itself executed attacker-controlled SQL, independent of any
// response-body or timing inference.
func checkOOB(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType, possibleDBMS string,
) (*InjectionResult, error) {
	oc := rs.OAST
	if oc == nil {
		return nil, fmt.Errorf("oob: no OAST client")
	}

	dbms := possibleDBMS
	if dbms == "" {
		dbms = cfg.DBMS
	}
	vectors := oast.For(dbms)
	if len(vectors) == 0 {
		return nil, fmt.Errorf("oob: no vectors for DBMS %q", dbms)
	}

	ictx := inject.InjectCtx{
		URL:           cfg.URL,
		Data:          cfg.Data,
		Headers:       headers,
		Parameter:     param,
		InjectionType: injectionType,
		IsMultipart:   rs.IsMultipart,
		IsJSON:        rs.IsJSON,
		IsXML:         rs.IsXML,
		Backend:       dbms,
	}

	origValue := strings.ReplaceAll(param.Value, "*", "")
	// A benign literal keeps the vector's data-carrying shape intact while the
	// unique label does the correlation work.
	const probeQuery = "'sqlex'"

	prefixes, suffixes := oast.Prefixes, oast.Suffixes
	if cfg.Prefix != "" || cfg.Suffix != "" {
		prefixes, suffixes = []string{cfg.Prefix}, []string{cfg.Suffix}
	} else if cfg.Level < 3 {
		// Keep the batch small at default level; these cover the common cases.
		prefixes = []string{"", "'", "\"", "')"}
		suffixes = []string{"-- -", "#"}
	}

	var fired []oobVariant
	idx := 0
	for _, v := range vectors {
		for _, pre := range prefixes {
			for _, suf := range suffixes {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				default:
				}
				idx++
				label := fmt.Sprintf("s%dx", idx)
				domain := oc.Subdomain(label)
				body := oast.Render(v.Vector, domain, probeQuery, origValue)
				rendered := pre + " " + body + " " + suf
				if pre == "" {
					rendered = body + " " + suf
				}
				if _, err := inject.Expression(ctx, cfg, rs, client, ictx, rendered, false); err != nil {
					continue
				}
				fired = append(fired, oobVariant{
					label: label, payload: v, domain: domain,
					rendered: rendered, prefix: pre, suffix: suf,
				})
			}
		}
	}

	if len(fired) == 0 {
		return nil, fmt.Errorf("oob: no payloads delivered")
	}
	if oc.Static() {
		// Operator-supplied collaborator domain: we cannot poll, so surface the
		// payloads and let them correlate by hand.
		return nil, fmt.Errorf("oob: %d payloads delivered to %s — check your collaborator for callbacks",
			len(fired), oc.Domain())
	}

	// Every message below has to say whether the callback channel itself was
	// proven to work, because a silence means opposite things either way.
	channel := "channel verified"
	if !rs.OASTVerified {
		channel = "channel self-test failed, so this is inconclusive"
	}

	interactions := oc.WaitFor(ctx, "", cfg.OASTTimeout)
	if len(interactions) == 0 {
		// Distinguish the two very different silences: the target made no
		// outbound request, or nothing from here can reach the collaborator.
		if !rs.OASTVerified {
			return nil, fmt.Errorf(
				"oob: no callback within %s, and the channel self-test also failed — result is inconclusive, not negative",
				cfg.OASTTimeout)
		}
		return nil, fmt.Errorf("oob: no callback within %s (%s, so the target made no outbound request)",
			cfg.OASTTimeout, channel)
	}

	for _, in := range interactions {
		hay := strings.ToLower(in.FullID + " " + in.RawRequest)
		for _, v := range fired {
			if !strings.Contains(hay, strings.ToLower(v.label)) {
				continue
			}
			backend := v.payload.DBMS
			vector := v.prefix + " " + v.payload.Vector + " " + v.suffix
			return &InjectionResult{
				Vulnerable:     true,
				URL:            cfg.URL,
				Data:           cfg.Data,
				Parameter:      param,
				Backend:        backend,
				InjectionType:  injectionType,
				PayloadType:    "out-of-band",
				Title:          v.payload.Title,
				Vector:         v.payload.Vector,
				PreparedVector: vector,
				Prefix:         v.prefix + " ",
				Suffix:         " " + v.suffix,
				Payload:        v.rendered,
				Base:           base,
				Vectors:        map[string]string{"oob_vector": vector},
				Confidence:     "confirmed",
				OOBDomain:      v.domain,
				Evidence: fmt.Sprintf(
					"%s interaction from %s for %s at %s (requires: %s)",
					strings.ToUpper(in.Protocol), in.RemoteAddress, in.FullID, in.Timestamp, v.payload.Requires),
			}, nil
		}
	}
	// Anything left over did not carry one of this run's labels, so it cannot
	// have come from a payload we sent. A shared collaborator domain attracts a
	// steady trickle of such lookups -- public resolvers probing the bare
	// domain, underscore-prefixed service queries, this run's own channel
	// self-test -- and counting them as evidence would manufacture findings.
	// They are summarised, and listed at -v 2 for an operator who wants to look.
	var unrelated []string
	for _, in := range interactions {
		if oc.IsSelfTest(in) {
			continue
		}
		unrelated = append(unrelated,
			fmt.Sprintf("%s %s from %s", strings.ToUpper(in.Protocol), in.FullID, in.RemoteAddress))
	}
	if len(unrelated) == 0 {
		return nil, fmt.Errorf("oob: no callback within %s beyond this run's own channel self-test (%s)",
			cfg.OASTTimeout, channel)
	}
	if cfg.Verbose >= 2 {
		shown := unrelated
		if len(shown) > 5 {
			shown = shown[:5]
		}
		return nil, fmt.Errorf(
			"oob: no callback carried a payload label within %s (%s; %d unrelated lookup(s) of the collaborator domain: %s)",
			cfg.OASTTimeout, channel, len(unrelated), strings.Join(shown, "; "))
	}
	return nil, fmt.Errorf(
		"oob: no callback carried a payload label within %s (%s; %d unrelated lookup(s) of the collaborator domain ignored as noise, -v 2 lists them)",
		cfg.OASTTimeout, channel, len(unrelated))
}
