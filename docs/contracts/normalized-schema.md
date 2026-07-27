# Normalized finding schema

`schemas/normalized-finding-v1.schema.json` is generated from the strict Pydantic
`NormalizedFinding` model. `make schema-validate` fails when the committed schema drifts.

Version `1.0` contains:

- deterministic finding ID, source and repository;
- artifact and package/component;
- installed and optional fixed version;
- normalized severity and vulnerability identifiers;
- bounded evidence and HTTP(S) references;
- remediation availability;
- optional known-exploited, EPSS, CVSS and attack-vector metadata;
- policy decision and recommended next action.

Every object forbids unknown fields. Strings and collection sizes are bounded. Scanner fields
that cannot be mapped without ambiguity must be rejected or documented in a new adapter version,
not silently dropped.
