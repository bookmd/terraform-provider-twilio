package iam

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/RJPearson94/terraform-provider-twilio/twilio/common"
	"github.com/RJPearson94/terraform-provider-twilio/twilio/utils"
	"github.com/RJPearson94/twilio-sdk-go/client"
	sdkUtils "github.com/RJPearson94/twilio-sdk-go/utils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

type restrictedKeyInput struct {
	AccountSid   string `form:"AccountSid,omitempty"`
	FriendlyName string `form:"FriendlyName"`
	KeyType      string `form:"KeyType,omitempty"`
	Policy       string `form:"Policy"`
}

type restrictedKeyPolicy struct {
	Allow []string `json:"allow"`
}

type restrictedKey struct {
	Sid          string               `json:"sid"`
	FriendlyName string               `json:"friendly_name"`
	Secret       string               `json:"secret"`
	Policy       restrictedKeyPolicy  `json:"policy"`
	DateCreated  sdkUtils.RFC2822Time `json:"date_created"`
	DateUpdated  sdkUtils.RFC2822Time `json:"date_updated"`
}

func resourceIamRestrictedApiKey() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceRestrictedApiKeyCreate,
		ReadContext:   resourceRestrictedApiKeyRead,
		UpdateContext: resourceRestrictedApiKeyUpdate,
		DeleteContext: resourceRestrictedApiKeyDelete,

		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(10 * time.Minute),
			Read:   schema.DefaultTimeout(5 * time.Minute),
			Update: schema.DefaultTimeout(10 * time.Minute),
			Delete: schema.DefaultTimeout(10 * time.Minute),
		},

		Schema: map[string]*schema.Schema{
			"sid": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The unique SID assigned to this API key by Twilio",
			},
			"account_sid": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: utils.AccountSidValidation(),
				Description:  "The SID of the account that owns this API key. Changing this forces a new resource",
			},
			"friendly_name": {
				Type:         schema.TypeString,
				Optional:     true,
				ValidateFunc: validation.StringLenBetween(0, 64),
				Description:  "A human-readable label for the API key. Must be between 0 and 64 characters",
			},
			"permissions": {
				Type:        schema.TypeSet,
				Required:    true,
				MinItems:    1,
				MaxItems:    200,
				Description: "The Twilio permissions the API key is allowed to use, such as `/twilio/messaging/messages/read`. Everything else is denied",
				Elem: &schema.Schema{
					Type:         schema.TypeString,
					ValidateFunc: validation.StringMatch(regexp.MustCompile(`^/twilio/\S+$`), "must be a permission path starting with /twilio/"),
				},
			},
			"secret": {
				Type:        schema.TypeString,
				Computed:    true,
				Sensitive:   true,
				Description: "The secret for the API key, used for authentication. Sensitive -- will not be shown in logs or plans. Only available on initial creation",
			},
			"date_created": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The date and time the API key was created, in RFC 3339 format",
			},
			"date_updated": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The date and time the API key was last updated, in RFC 3339 format",
			},
		},
	}
}

func resourceRestrictedApiKeyCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	input, err := restrictedKeyInputFrom(d)
	if err != nil {
		return diag.FromErr(err)
	}
	input.AccountSid = d.Get("account_sid").(string)
	input.KeyType = "restricted"

	key := &restrictedKey{}
	if err := sendRestrictedKey(ctx, meta, http.MethodPost, "", input, key); err != nil {
		return diag.Errorf("Failed to create restricted api key: %s", err.Error())
	}

	d.SetId(key.Sid)
	d.Set("secret", key.Secret)
	return setRestrictedKey(d, key)
}

func resourceRestrictedApiKeyRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	key := &restrictedKey{}
	if err := sendRestrictedKey(ctx, meta, http.MethodGet, d.Id(), nil, key); err != nil {
		if utils.IsNotFoundError(err) {
			d.SetId("")
			return nil
		}
		return diag.Errorf("Failed to read restricted api key: %s", err.Error())
	}
	return setRestrictedKey(d, key)
}

func resourceRestrictedApiKeyUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	input, err := restrictedKeyInputFrom(d)
	if err != nil {
		return diag.FromErr(err)
	}

	key := &restrictedKey{}
	if err := sendRestrictedKey(ctx, meta, http.MethodPost, d.Id(), input, key); err != nil {
		return diag.Errorf("Failed to update restricted api key: %s", err.Error())
	}
	return setRestrictedKey(d, key)
}

func resourceRestrictedApiKeyDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	if err := sendRestrictedKey(ctx, meta, http.MethodDelete, d.Id(), nil, nil); err != nil && !utils.IsNotFoundError(err) {
		return diag.Errorf("Failed to delete restricted api key: %s", err.Error())
	}

	d.SetId("")
	return nil
}

func restrictedKeyInputFrom(d *schema.ResourceData) (*restrictedKeyInput, error) {
	policy := restrictedKeyPolicy{}
	for _, permission := range d.Get("permissions").(*schema.Set).List() {
		policy.Allow = append(policy.Allow, permission.(string))
	}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	return &restrictedKeyInput{
		FriendlyName: d.Get("friendly_name").(string),
		Policy:       string(policyJSON),
	}, nil
}

func sendRestrictedKey(ctx context.Context, meta interface{}, method string, sid string, input interface{}, output interface{}) error {
	op := client.Operation{Method: method, URI: "/Keys", ContentType: client.URLEncoded}
	if sid != "" {
		op.URI = "/Keys/{sid}"
		op.PathParams = map[string]string{"sid": sid}
	}
	return meta.(*common.TwilioClient).IAM.Send(ctx, op, input, output)
}

func setRestrictedKey(d *schema.ResourceData, key *restrictedKey) diag.Diagnostics {
	d.Set("sid", key.Sid)
	d.Set("friendly_name", key.FriendlyName)
	if key.DateCreated.Time != nil {
		d.Set("date_created", key.DateCreated.Time.Format(time.RFC3339))
	}
	if key.DateUpdated.Time != nil {
		d.Set("date_updated", key.DateUpdated.Time.Format(time.RFC3339))
	}
	if err := d.Set("permissions", key.Policy.Allow); err != nil {
		return diag.FromErr(err)
	}
	return nil
}
