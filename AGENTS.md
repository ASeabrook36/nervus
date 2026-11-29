# nervus

nervus is an MCP bastion: it gives any AI agent, from any project, programmatic SSH access to a fleet of machines, with per-client tokens and an append-only audit log. See `decisions/0001-mcp-bastion.md` for the founding decision.

"The operator" below is whoever runs the installation of nervus you are working for.

**An installation's own rules come first.** Where this repository holds `deployment/README.md`, read it before anything else: it is that installation's deployment record, says what is particular to it and where its work stands, and adds to the rules below. A copy without one is nervus alone, and these rules are all there is.

## Operating rules

1. One step at a time. A step is one file, or one module with its tests. State the reasoning, do the step, wait for confirmation.
2. Never act on a machine from documented facts; read state off the machine first. Documented facts may be recorded only with their provenance stated.
3. Verify behaviour, not exit codes. Truncated output is not evidence.
4. Documentation is committed immediately after state changes, not in advance. ADRs precede or immediately follow execution. A record of what was done on a machine is written as it is done.
5. Each substantive change is its own commit, message says what and why.
6. `decisions/` is the authoritative record. A decision not in an ADR is not a decision. If a design question arises that ADR-0001 does not answer, stop and report it; do not resolve it.
7. Secrets never enter the repository. `secrets/` is gitignored from the first commit.
8. Do not run ahead of the installation's record of where its work stands, where it has one.
9. Until nervus is running, sessions that touch the fleet run from the operator's own computer. Remote sessions do repository-only work.
10. Write for the operator, who may not be a programmer. Lead with why. No hedging. Define jargon. Own errors immediately.
11. Decision records and code name no system of any one installation: no host, address, hardware or network. An ADR says what testing showed and cites the procedure by number; numbers in it are nervus' defaults, not one machine's. Code learns what a host is for from the inventory, never from its name. The specifics, with their provenance (rule 2), belong in the installation's deployment record, which is never published. See ADR-0019.
