---
page_title: "twilio_iam_restricted_api_key Resource - twilio"
subcategory: "IAM"
description: |-
  
---

# twilio_iam_restricted_api_key Resource

Manages a Restricted API Key, which can only use the Twilio permissions you list. See the [API docs](https://www.twilio.com/docs/iam/api-keys/key-resource-v1) for more information

!> The `secret` is stored in the Terraform state. Anyone who can read the state can use the key

~> Requests for this resource are never retried, whatever `retry_attempts` is set to. Repeating a create whose response was lost would leave a second key that Terraform does not know about

## Example Usage

```hcl
resource "twilio_iam_restricted_api_key" "restricted_api_key" {
  account_sid   = "ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
  friendly_name = "Read messages"
  permissions   = ["/twilio/messaging/messages/read"]
}
```

## Schema

### Required

- `account_sid` (String) The SID of the account that owns this API key. Changing this forces a new resource
- `permissions` (Set of String) The Twilio permissions the API key is allowed to use, such as `/twilio/messaging/messages/read`. Everything else is denied. Between 1 and 200 permissions. See the [permissions list](https://www.twilio.com/docs/iam/api-keys/restricted-api-keys)

### Optional

- `friendly_name` (String) A human-readable label for the API key. Must be between 0 and 64 characters
- `timeouts` (Block, Optional) (see [below for nested schema](#nestedblock--timeouts))

### Read-Only

- `date_created` (String) The date and time the API key was created, in RFC 3339 format
- `date_updated` (String) The date and time the API key was last updated, in RFC 3339 format
- `id` (String) The ID of this resource.
- `secret` (String, Sensitive) The secret for the API key, used for authentication. Sensitive -- will not be shown in logs or plans. Only available on initial creation
- `sid` (String) The unique SID assigned to this API key by Twilio

<a id="nestedblock--timeouts"></a>
### Nested Schema for `timeouts`

Optional:

- `create` (String)
- `delete` (String)
- `read` (String)
- `update` (String)

## Import

Not supported, because Twilio never returns the secret of an existing key
