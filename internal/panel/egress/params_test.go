package egress

import (
	"errors"
	"strings"
	"testing"

	panelv1 "github.com/urbnywrt/postern/gen/go/postern/panel/v1"
	"github.com/urbnywrt/postern/internal/panel/store"
)

func TestParamsJSONSubscriptionUserAgent(t *testing.T) {
	const kind = store.EgressKindXraySubscription
	const subURL = "https://sub.example.com/s/abc"

	got, err := paramsJSON(kind, &panelv1.EgressParams{Url: subURL, UserAgent: " v2rayA/2.2 "}, "")
	if err != nil {
		t.Fatalf("with a UA: %v", err)
	}
	if want := `{"url":"` + subURL + `","select":"all","user_agent":"v2rayA/2.2"}`; got != want {
		t.Errorf("with a UA: got %s, want %s", got, want)
	}

	plain, err := paramsJSON(kind, &panelv1.EgressParams{Url: subURL}, "")
	if err != nil {
		t.Fatalf("without a UA: %v", err)
	}
	if want := `{"url":"` + subURL + `","select":"all"}`; plain != want {
		t.Errorf("without a UA: got %s, want %s", plain, want)
	}

	kept, err := paramsJSON(kind, &panelv1.EgressParams{UserAgent: "clash"}, plain)
	if err != nil {
		t.Fatalf("an update without url: %v", err)
	}
	if want := `{"url":"` + subURL + `","select":"all","user_agent":"clash"}`; kept != want {
		t.Errorf("an update without url: got %s, want %s", kept, want)
	}

	cleared, err := paramsJSON(kind, &panelv1.EgressParams{}, got)
	if err != nil {
		t.Fatalf("an update that clears the UA: %v", err)
	}
	if cleared != plain {
		t.Errorf("an update that clears the UA: got %s, want %s", cleared, plain)
	}

	view, _ := paramsView(kind, got)
	if view.GetUserAgent() != "v2rayA/2.2" {
		t.Errorf("paramsView: user_agent = %q, want v2rayA/2.2", view.GetUserAgent())
	}

	for _, bad := range []string{"v2rayA\t2.2", "a\nb", "клиент", strings.Repeat("a", 257)} {
		if _, err := paramsJSON(kind, &panelv1.EgressParams{Url: subURL, UserAgent: bad}, ""); !errors.Is(err, errParams) {
			t.Errorf("UA %q: err = %v, want errParams", bad, err)
		}
	}

	if _, err := paramsJSON(store.EgressKindXrayURI, &panelv1.EgressParams{Uri: "vless://x", UserAgent: "clash"}, ""); !errors.Is(err, errParams) {
		t.Errorf("a UA on xray-uri: err = %v, want errParams", err)
	}
}
