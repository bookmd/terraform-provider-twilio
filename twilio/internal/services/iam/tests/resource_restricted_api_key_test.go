package tests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/RJPearson94/terraform-provider-twilio/twilio"
	"github.com/RJPearson94/terraform-provider-twilio/twilio/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	restrictedKeyName    = "twilio_iam_restricted_api_key.test"
	restrictedKeySid     = "SKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	restrictedKeyAccount = "ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	readMessages         = "/twilio/messaging/messages/read"
	updateMessages       = "/twilio/messaging/messages/update"
)

// fakeKeysAPI stands in for https://iam.twilio.com/v1/Keys and holds at most one key.
type fakeKeysAPI struct {
	mu        sync.Mutex
	key       map[string]interface{}
	creates   []url.Values
	createErr error
	nullDates bool
}

func (f *fakeKeysAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	form := url.Values{}
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if form, err = url.ParseQuery(string(body)); err != nil {
			return nil, err
		}
	}

	request := req.Method + " " + req.URL.String()
	keyURL := "https://iam.twilio.com/v1/Keys/" + restrictedKeySid

	if request == "POST https://iam.twilio.com/v1/Keys" {
		f.creates = append(f.creates, form)
		if f.createErr != nil {
			return nil, f.createErr
		}
		f.key = map[string]interface{}{"sid": restrictedKeySid}
		if !f.nullDates {
			f.key["date_created"] = "Mon, 13 Jun 2016 22:50:08 +0000"
			f.key["date_updated"] = "Mon, 13 Jun 2016 22:50:08 +0000"
		}
		f.store(form)
		created := map[string]interface{}{"secret": "the-secret"}
		for k, v := range f.key {
			created[k] = v
		}
		return respond(req, http.StatusCreated, created), nil
	}
	if f.key == nil {
		return respond(req, http.StatusNotFound, map[string]interface{}{"status": 404, "message": "not found"}), nil
	}

	switch request {
	case "GET " + keyURL:
		return respond(req, http.StatusOK, f.key), nil
	case "POST " + keyURL:
		f.store(form)
		return respond(req, http.StatusOK, f.key), nil
	case "DELETE " + keyURL:
		f.key = nil
		return respond(req, http.StatusNoContent, nil), nil
	}
	return nil, fmt.Errorf("unexpected request %s", request)
}

func (f *fakeKeysAPI) store(form url.Values) {
	f.key["friendly_name"] = form.Get("FriendlyName")
	f.key["policy"] = json.RawMessage(form.Get("Policy"))
}

func respond(req *http.Request, status int, body interface{}) *http.Response {
	content := ""
	if body != nil {
		encoded, _ := json.Marshal(body)
		content = string(encoded)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(content)),
		Request:    req,
	}
}

func fakeTwilio(api *fakeKeysAPI) map[string]func() (*schema.Provider, error) {
	return map[string]func() (*schema.Provider, error){
		"twilio": func() (*schema.Provider, error) {
			provider := twilio.Provider()
			configure := provider.ConfigureContextFunc
			provider.ConfigureContextFunc = func(ctx context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
				meta, diags := configure(ctx, d)
				if !diags.HasError() {
					meta.(*common.TwilioClient).IAM.GetRestyClient().SetTransport(api)
				}
				return meta, diags
			}
			return provider, nil
		},
	}
}

func restrictedKeyConfig(friendlyName string, permissions ...string) string {
	encoded, _ := json.Marshal(permissions)
	return fmt.Sprintf(`
provider "twilio" {
  account_sid = %[1]q
  auth_token  = "token"
}

resource "twilio_iam_restricted_api_key" "test" {
  account_sid   = %[1]q
  friendly_name = %[2]q
  permissions   = %[3]s
}
`, restrictedKeyAccount, friendlyName, encoded)
}

func TestTwilioIAMRestrictedAPIKey_lifecycle(t *testing.T) {
	api := &fakeKeysAPI{}

	resource.UnitTest(t, resource.TestCase{
		ProviderFactories: fakeTwilio(api),
		CheckDestroy: func(*terraform.State) error {
			if api.key != nil {
				return errors.New("the key was not deleted")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: restrictedKeyConfig("backend", readMessages),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(restrictedKeyName, "sid", restrictedKeySid),
					resource.TestCheckResourceAttr(restrictedKeyName, "secret", "the-secret"),
					resource.TestCheckResourceAttr(restrictedKeyName, "date_created", "2016-06-13T22:50:08Z"),
					resource.TestCheckTypeSetElemAttr(restrictedKeyName, "permissions.*", readMessages),
				),
			},
			{
				Config: restrictedKeyConfig("backend-api", readMessages, updateMessages),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(restrictedKeyName, "friendly_name", "backend-api"),
					resource.TestCheckResourceAttr(restrictedKeyName, "permissions.#", "2"),
					resource.TestCheckResourceAttr(restrictedKeyName, "secret", "the-secret"),
				),
			},
			{
				PreConfig: func() {
					api.key["policy"] = json.RawMessage(`{"allow":["/twilio/messaging/messages/create"]}`)
				},
				Config: restrictedKeyConfig("backend-api", readMessages),
				Check: func(*terraform.State) error {
					if policy := string(api.key["policy"].(json.RawMessage)); policy != `{"allow":["`+readMessages+`"]}` {
						return fmt.Errorf("permissions changed outside Terraform were not put back: %s", policy)
					}
					return nil
				},
			},
		},
	})

	if len(api.creates) != 1 {
		t.Fatalf("expected one create, got %d", len(api.creates))
	}
	want := url.Values{
		"AccountSid":   {restrictedKeyAccount},
		"FriendlyName": {"backend"},
		"KeyType":      {"restricted"},
		"Policy":       {`{"allow":["` + readMessages + `"]}`},
	}
	if got := api.creates[0].Encode(); got != want.Encode() {
		t.Fatalf("create sent %s, want %s", got, want.Encode())
	}
}

func TestTwilioIAMRestrictedAPIKey_createWithoutDates(t *testing.T) {
	resource.UnitTest(t, resource.TestCase{
		ProviderFactories: fakeTwilio(&fakeKeysAPI{nullDates: true}),
		Steps: []resource.TestStep{{
			Config: restrictedKeyConfig("backend", readMessages),
			Check:  resource.TestCheckResourceAttr(restrictedKeyName, "secret", "the-secret"),
		}},
	})
}

func TestTwilioIAMRestrictedAPIKey_createIsNotRetried(t *testing.T) {
	api := &fakeKeysAPI{createErr: errors.New("connection reset")}

	resource.UnitTest(t, resource.TestCase{
		ProviderFactories: fakeTwilio(api),
		Steps: []resource.TestStep{{
			Config:      restrictedKeyConfig("backend", readMessages),
			ExpectError: regexp.MustCompile("connection reset"),
		}},
	})

	if len(api.creates) != 1 {
		t.Fatalf("expected one create, got %d", len(api.creates))
	}
}

func TestTwilioIAMRestrictedAPIKey_invalidPermission(t *testing.T) {
	resource.UnitTest(t, resource.TestCase{
		ProviderFactories: fakeTwilio(&fakeKeysAPI{}),
		Steps: []resource.TestStep{{
			Config:      restrictedKeyConfig("backend", "messages/read"),
			ExpectError: regexp.MustCompile("must be a permission path"),
		}},
	})
}
