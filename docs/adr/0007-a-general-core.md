# A general core: the Host and the API know nothing about coding

The first use of fenice is one VM per coding project, but the Host, the API,
the network, storage and backups know nothing about GitHub, Claude or code.
The coding features (the dev setup script, the GitHub token, the signing key,
the Claude login) are optional steps that the CLI runs over SSH into the VM
(`fenice create --repo`). So the Host never holds a GitHub token, and other
uses (services, fuzzing, throwaway sandboxes) fit later by adding options,
not by redesigning.

The Spec has a Network policy field with `egress: internet` and
`ingress: none`, the only values in v1, and per-VM `backup` and `autostart`
settings, on by default.

## Considered options

- **Coding in the Spec** (a `repo` field that the Host acts on): simpler at
  first, but the Host would then handle GitHub tokens, and every new use
  would change the API.
- **No Network policy field until it is needed**: adding the field later
  changes every stored Spec and every client. A field with one allowed value
  costs nothing now.

## Consequences

- The Base image is minimal Debian (decision 31). Coding tools come from
  `guest/setup/dev.sh`, which runs only with `--repo`.
- `feniced` must refuse any Network policy value other than the v1 values,
  so a new value is a deliberate change.
- Templates, open ports, ephemeral VMs and exceptions to the "no home
  network" rule go into the Network policy and the Spec later.
