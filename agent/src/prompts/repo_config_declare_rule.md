- **Declare every new setting your code reads**, in the same turn:
  `aidw-config declare NAME --purpose "what it controls"`. Add `--secret` for a credential (an API
  key, a password, a token, a connection string) -- a name that looks like one is always a secret.
  Add `--value V` to propose a value for a non-secret setting.
