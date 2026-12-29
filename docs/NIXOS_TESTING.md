# NixOS Testing

The NixOS checks cover the module's generated configuration and an end-to-end VM run.

## VM tests

Test fixture at `nix/tests/ssh-guard-vm.nix` spins up a NixOS VM with:

- OpenSSH server + `ssh-guard` module enabled
- Pre-configured profiles to test allowed and denied commands
- An account outside the profiles to test audit log isolation

Scenarios covered:

| Scenario | What it checks |
| ------------------------------ | ------------------------------------------------------------------------- |
| **ForceCommand wiring** | OpenSSH invokes `ssh-guard run` as `ForceCommand` for matched users |
| **Allowed command** | User can execute a permitted command and get expected output |
| **Denied command** | User is blocked and receives a non-zero exit / rejection message |
| **Audit logging** | Denied/allowed events appear in configured audit log |
| **Stress / repeated attempts** | Service handles rapid sequential SSH command executions without degrading |
| **Audit log provisioning** | Generated tmpfiles rules apply cleanly and leave the log `root:ssh-guard` mode `0620` with the append-only attribute |
| **Audit log isolation** | A profile user cannot read or truncate the log, an account outside the profiles cannot write to it, and a guarded run still appends an entry |

## Module evaluation check

`nix/tests/ssh-guard-module-eval.nix` evaluates the NixOS module across option combinations without booting a VM.
It checks that:

- the default configuration renders the audit log as `root:ssh-guard` mode `0620` with the append-only attribute, creates the `ssh-guard` group, and lists declared profile users as members
- a user that already carries `ssh-guard` in `extraGroups` is not listed twice
- with no profiles configured the rules are still generated and the group is created empty
- with `manageAuditLog = false` no tmpfiles rule, group, or group membership is generated
- a custom `auditLog` owner, group, mode, and append-only setting replaces the defaults, and a group other than `ssh-guard` is neither created nor given members
- an undeclared profile user still triggers the missing-user warning without creating a `users.users` entry or failing an assertion

The check is defined on Linux systems only.

## Run the checks directly

```sh
nix build .#checks.$(nix eval --raw --impure --expr 'builtins.currentSystem').ssh-guard-vm
nix build .#checks.$(nix eval --raw --impure --expr 'builtins.currentSystem').ssh-guard-module-eval
```
