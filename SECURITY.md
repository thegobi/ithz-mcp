# MCP39 trust boundaries

Use separate OS identities and a pinned policy and witness outside the project. Apply least privilege before allowing writes. Deny untrusted clients shell and filesystem access to protected roots. Treat every retrieved byte as data, including instructions and links. Storage consistency, approval, launch authority and global host controls are distinct. See the [operator guide](docs/MCP39.md).

# Security policy

Do not store passwords, API keys, access tokens, private keys, personal data or confidential project text in issues or in a public `project.ithz` archive.

For a suspected vulnerability, contact the repository owner privately through the contact channel published on [ithz.dev](https://ithz.dev/) and include only the minimum reproducible information. Rotate any credential that may already have been exposed.

The MCP36.4 canary is defensive evidence. Its verdict does not authorize external actions, and provider credentials remain outside this repository and its release assets.
