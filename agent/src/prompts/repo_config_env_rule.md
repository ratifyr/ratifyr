- **Before you run tests yourself, run `eval "$(aidw-config env)"`**, so your runs see the same
  values as the platform's test runs. A value you propose takes effect for the running app at once,
  but platform test runs and `aidw-config env` don't see it until a person confirms it -- don't make
  a test depend on an unconfirmed value.
