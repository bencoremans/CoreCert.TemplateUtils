# CoreCert.TemplateUtils repository instructions

- Use an existing issue where possible. Record the scope, acceptance criteria, and required evidence. Assign a coordinator and apply the relevant repository labels. Use sub-issues for separately deliverable work and **Blocked by** for hard dependencies.
- Include the issue number in the work branch name and open a draft PR when the first substantive change is ready and publication is authorized.
- Describe the change, tested revision, commands, results, and remaining validation in the PR. Distinguish offline checks from observed directory behavior. Use a closing reference only when a PR to the default branch completes the issue, and verify after merge that the intended issue was closed. Keep the issue open while required validation remains.
- Follow the repository's review and branch protections. Obtain maintainer approval before merging and follow any independent review requirement. Before a live directory write, obtain explicit authorization for the target DC and objects, verify prerequisites and recovery, and preserve evidence if a consequential operation fails.
- Read the [README](README.md) before changing or testing the module. Preserve the supported Windows PowerShell 5.1 and JSON bundle contract unless the change explicitly revises it. Use the documented preview and readback for affected create, update, and removal behavior. Use fictitious identifiers in examples and keep credentials out of evidence.
- When using Kanban, verify the destination column's current limit and count before starting, delegating, or moving work. Count PRs and blocked work from the unfiltered items. Exclude only issues explicitly marked as tracking-only with no implementation work. Verify unknown values first. If the destination column is at or above its limit, admit work only with prior explicit approval from the designated decision owner for that specific item and destination column. A routine task assignment does not qualify as an exception. Finish existing work or resolve its blockers without adding new work.

## Operator interfaces for deployable components

For each deployable component, provide unattended PowerShell 7 management and an interactive wizard where operators deploy or administer it. Both interfaces must use the same validation, planning and execution functions. Preserve this module's Windows PowerShell 5.1 support and JSON bundle contract. Treat the wizard as a requirement for new deployment interfaces until implemented and verified.

Load settings from a documented configuration file or collect them interactively. Validate required values, types, target identity, permissions and dependencies before planning. Save reusable non-secret settings in a protected environment profile outside the checkout. Restrict access to authorized operators and verify the profile location and permissions before use. Use approved secret references and never write credentials to settings or logs. Show the same scoped plan in both interfaces.

Expose Plan, Apply, Test and Rollback where applicable. Bound read-only phases to the documented targets and permitted reads, with no writes or implicit changes. Document missing platform support and the resulting blocked operations explicitly. Plan must be read-only. Apply must require the documented authorization and confirmation, limit changes to the approved targets and record evidence. Test must read back actual state. Define recovery before changes, including when rollback is unsafe and evidence must be preserved. Do not retry consequential directory failures automatically.

### Operator instructions

For each supported deployment operation, maintain an operator guide with the executable commands and configuration examples. State the role, host, required rights, inputs, expected readback, failure handling and recovery for each step. Document these steps in order.

1. Prepare and validate settings on the management host as the authorized operator. Confirm the target and required permissions. Stop on validation failure and correct the input before proceeding.
2. Run Plan with the validated settings. Review the exact targets and changes. Preserve the plan and obtain the required approval before Apply.
3. Apply only the approved plan on the designated host with the required rights. Record the operation result. On an unexpected directory failure, stop further changes and preserve evidence for reconciliation.
4. Run Test against the target and compare the readback with the approved plan. Record the result. If it differs, follow the documented recovery decision and verify the resulting state.
5. Where rollback is supported, document its prerequisites and command, and verify the restored state. If safe recovery cannot be established, stop and escalate to the authorized operator.

Require evidence from one end-to-end exercise starting from a documented initial state, covering both applicable management paths through the wizard and unattended PowerShell. Use fictitious settings and an explicitly authorized test target. Follow the documented steps through plan, approval, apply, readback and applicable recovery. Record the revision, commands, observed results and untested behavior for each path. Document any inapplicable path and the reason. Offline checks do not establish live directory behavior.
