# SignSecure database configuration

This directory was initialized with Supabase CLI 3.8.0. It contains the local configuration and the exact existing migration from hosted project `pkfbjsshsgkuncoicevv` (SignSecure).

The migration is already applied to that project. Do not run it twice or create a duplicate baseline. The CLI-generated config is for development only, not a copy of production settings. SignSecure uses its own Python authentication, not Supabase Auth. The private schema must not be exposed through the Data API.

To establish a CLI connection from a trusted computer, install the CLI, run `supabase login`, then `supabase link --project-ref pkfbjsshsgkuncoicevv` from the repository root. Never commit secrets or CLI state. Review any migration or config diff and obtain explicit approval before running a remote push or deployment.

For connection and app startup, see [the application README](../SignSecure-v7-PostgreSQL/README.md).
