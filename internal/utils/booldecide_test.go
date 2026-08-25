package utils

import (
	"fmt"
	"strings"
	"testing"

	"github.com/SobhanYasami/sqlex/internal/request"
)

// page builds a response that echoes the injected payload back into the body,
// the way the PortSwigger product-filter lab does, followed by the rows the
// query returned.
func page(payload string, rows int) *request.HTTPResponse {
	var b strings.Builder
	fmt.Fprintf(&b, "<html><body><h1>Pets%s</h1><table>", payload)
	for i := 0; i < rows; i++ {
		fmt.Fprintf(&b, "<tr><th>Product %d</th><td>description of product %d</td></tr>", i, i)
	}
	b.WriteString("</table></body></html>")
	s := b.String()
	return &request.HTTPResponse{Text: s, FilteredText: s, ContentLength: -1, StatusCode: 200}
}

// An OR-based vector on a reflecting target: the true page lists every row, the
// false page lists only the ones the original category matched.
func orVectorRefs() (trueRef, falseRef *request.HTTPResponse) {
	return page("' OR 4336=4336-- x", 24), page("' OR 4336=4268-- x", 4)
}

func TestBooleanDecideOnReflectedPage(t *testing.T) {
	trueRef, falseRef := orVectorRefs()

	hit, ok := BooleanDecide(trueRef, falseRef, page("' OR ASCII(SUBSTR(x,1,1))>64-- y", 24), false)
	if !ok || !hit {
		t.Fatalf("true response classified as hit=%v decided=%v, want true/true", hit, ok)
	}

	hit, ok = BooleanDecide(trueRef, falseRef, page("' OR ASCII(SUBSTR(x,1,1))>126-- y", 4), false)
	if !ok || hit {
		t.Fatalf("false response classified as hit=%v decided=%v, want false/true", hit, ok)
	}
}

// The AND-based direction is the mirror image: there the *false* page is the
// short one and the base page matches the true one. The decision must not
// assume either direction.
func TestBooleanDecideIsDirectionAgnostic(t *testing.T) {
	trueRef, falseRef := page("' AND 4336=4336-- x", 4), page("' AND 4336=4268-- x", 0)

	if hit, ok := BooleanDecide(trueRef, falseRef, page("' AND 1=1-- y", 4), false); !ok || !hit {
		t.Fatalf("AND-vector true response: hit=%v decided=%v", hit, ok)
	}
	if hit, ok := BooleanDecide(trueRef, falseRef, page("' AND 1=2-- y", 0), false); !ok || hit {
		t.Fatalf("AND-vector false response: hit=%v decided=%v", hit, ok)
	}
}

func TestBooleanDecideRefusesIndistinguishableRefs(t *testing.T) {
	trueRef, falseRef := page("' OR 4336=4336-- x", 6), page("' OR 4336=4268-- x", 6)
	if _, ok := BooleanDecide(trueRef, falseRef, page("' OR 1=1-- y", 6), false); ok {
		t.Fatal("decided on references that differ only by the reflected payload")
	}
}

func TestBooleanDecideRefusesMissingRef(t *testing.T) {
	_, falseRef := orVectorRefs()
	if _, ok := BooleanDecide(nil, falseRef, page("' OR 1=1-- y", 24), false); ok {
		t.Fatal("decided without a true reference")
	}
}

// Why the nearest-reference decision exists: the detection-time comparison
// answers "do these two pages differ from the base by different amounts", which
// on a reflecting target is true for every single request, including one whose
// SQL condition is false.
func TestPageRatioCaseAloneCannotDecideInference(t *testing.T) {
	base := page("", 4)
	trueRef, falseRef := orVectorRefs()
	ratio := 0.0
	ratioCheck := false

	for _, tc := range []struct {
		name string
		resp *request.HTTPResponse
	}{
		{"condition true", page("' OR ASCII(SUBSTR(x,1,1))>64-- y", 24)},
		{"condition false", page("' OR ASCII(SUBSTR(x,1,1))>126-- y", 4)},
	} {
		br := CheckBooleanResponses(base, tc.resp, falseRef, 0, "", "", false,
			&ratio, false, nil, nil, &ratioCheck, []string{"Page Ratio"})
		if !br.Vulnerable {
			t.Fatalf("%s: expected the ratio comparison to report a difference", tc.name)
		}
	}

	// The nearest-reference decision separates the same two responses.
	if hit, ok := BooleanDecide(trueRef, falseRef, page("' OR ASCII(SUBSTR(x,1,1))>126-- y", 4), false); !ok || hit {
		t.Fatalf("nearest-reference decision failed to reject the false response: hit=%v decided=%v", hit, ok)
	}
}

// A blocked response carries neither answer. Scoring it against the references
// would hand back whichever block page happens to look nearer.
func TestBooleanDecideRefusesBlockedResponse(t *testing.T) {
	trueRef, falseRef := orVectorRefs()
	blocked := &request.HTTPResponse{
		Text:         "<html><head><title>Blocked</title></head><body><h1>403 Forbidden</h1></body></html>",
		FilteredText: "403 Forbidden",
		StatusCode:   403,
	}
	if _, ok := BooleanDecide(trueRef, falseRef, blocked, false); ok {
		t.Fatal("decided on a 403 block page")
	}
}
