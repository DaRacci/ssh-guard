{ self, pkgs }:

let
  inherit (pkgs) testers;

  sshGuardPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
  sshGuardModule = import ../modules/nixos/ssh-guard.nix { inherit self; };

  clientKey =
    pkgs.runCommandLocal "ssh-guard-test-client-key"
      {
        nativeBuildInputs = [ pkgs.openssh ];
      }
      ''
        mkdir -p "$out"
        ssh-keygen -t ed25519 -N "" -f "$out/id_ed25519"
        chmod 644 "$out/id_ed25519.pub"
      '';
in

testers.runNixOSTest {
  name = "ssh-guard-vm";

  nodes.server =
    { pkgs, lib, ... }:
    {
      imports = [ sshGuardModule ];

      services.openssh = {
        enable = true;
        settings = {
          PasswordAuthentication = false;
          PermitRootLogin = "no";
        };
      };

      services.ssh-guard = {
        enable = true;
        package = sshGuardPackage;

        settings = {
          global = {
            audit_log = "/var/log/ssh-guard-audit.log";
            audit_format = "logfmt";
            help_text = ''
              Allowed commands: echo
            '';
          };
        };

        profiles.main = {
          users = [ "testuser" ];
          settings = {
            rules = [
              {
                command = "echo";
                args = [ "{string}" ];
                action = {
                  type = "run";
                  binary = "${lib.getBin pkgs.coreutils}/bin/echo";
                  args = [ ];
                  timeout = "5s";
                };
              }
            ];
          };
        };
      };

      users.users.testuser = {
        isNormalUser = true;
        home = "/home/testuser";
        openssh.authorizedKeys.keyFiles = [ "${clientKey}/id_ed25519.pub" ];
      };

      users.users.outsider = {
        isNormalUser = true;
        home = "/home/outsider";
      };

      environment.etc."ssh-guard-test/id_ed25519".source = "${clientKey}/id_ed25519";
    };

  testScript = ''
    server.start()
    server.wait_for_unit("sshd")
    server.wait_for_unit("network.target")
    server.wait_for_open_port(22)

    key = "/root/.ssh/id_ed25519"
    server.succeed("mkdir -p /root/.ssh && cp /etc/ssh-guard-test/id_ed25519 " + key + " && chmod 600 " + key)

    opts = (
      "-o StrictHostKeyChecking=no "
      "-o UserKnownHostsFile=/dev/null "
      "-o LogLevel=ERROR "
      f"-i {key}"
    )

    # let sshd settle after boot
    server.sleep(2)

    with subtest("allowed command succeeds and produces expected output"):
      out = server.succeed(f"ssh {opts} testuser@localhost 'echo hello_from_ssh_guard'")
      assert "hello_from_ssh_guard" in out, f"expected hello_from_ssh_guard in output, got: {out}"

    with subtest("denied command fails with non-zero exit"):
      rc, out = server.execute(f"ssh {opts} testuser@localhost 'cat /etc/passwd'")
      assert rc != 0, f"denied command should fail, got rc={rc}"

    with subtest("case variant does not bypass guard"):
      rc, out = server.execute(f"ssh {opts} testuser@localhost 'ECHO world'")
      assert rc != 0, f"case variant should be denied, got rc={rc}"

    with subtest("audit log records allowed and denied attempts"):
      audit_text = server.succeed("cat /var/log/ssh-guard-audit.log")
      assert "allowed" in audit_text, "audit log missing 'allowed' entry"
      assert "denied" in audit_text, "audit log missing 'denied' entry"
      assert "hello_from_ssh_guard" in audit_text, "audit log missing command text"
      assert "cat /etc/passwd" in audit_text or "cat" in audit_text, "audit log missing denied command text"

    with subtest("burst of rapid SSH attempts"):
      for i in range(5):
        server.succeed(f"ssh {opts} testuser@localhost 'echo hello'")
        rc, _ = server.execute(f"ssh {opts} testuser@localhost 'whoami'")
        assert rc != 0, f"whoami should be denied on attempt {i}"

    with subtest("audit log grew with burst entries"):
      audit_wc = server.succeed("wc -l /var/log/ssh-guard-audit.log")
      line_count = int(audit_wc.strip().split()[0])
      assert line_count >= 13, f"audit log too small: {line_count} lines (expected >= 13)"

    with subtest("generated tmpfiles rules are valid"):
      out = server.succeed(
        "systemd-tmpfiles --create --prefix=/var/log/ssh-guard-audit.log 2>&1"
      )
      assert "Set file attribute requires argument" not in out, out
      assert "Cannot set file attributes" not in out, out

    with subtest("audit log is root:ssh-guard 0620 and append-only"):
      perms = server.succeed("stat -c '%a %U %G' /var/log/ssh-guard-audit.log").strip()
      assert perms == "620 root ssh-guard", f"unexpected audit log permissions: {perms}"
      attrs = server.succeed(
        "${pkgs.e2fsprogs}/bin/lsattr /var/log/ssh-guard-audit.log"
      ).split()[0]
      assert "a" in attrs, f"audit log is not append-only: {attrs}"

    with subtest("profile user cannot read or truncate the audit log"):
      rc, out = server.execute(
        "su -s /bin/sh testuser -c 'cat /var/log/ssh-guard-audit.log'"
      )
      assert rc != 0, f"profile user could read the audit log: {out}"
      rc, out = server.execute(
        "su -s /bin/sh testuser -c 'truncate -s 0 /var/log/ssh-guard-audit.log'"
      )
      assert rc != 0, f"profile user could truncate the audit log: {out}"

    with subtest("profile user's guarded run is still recorded"):
      out = server.succeed(f"ssh {opts} testuser@localhost 'echo recorded_after_checks'")
      assert "recorded_after_checks" in out, f"expected echo output, got: {out}"
      audit_text = server.succeed("cat /var/log/ssh-guard-audit.log")
      assert "recorded_after_checks" in audit_text, (
        "guarded run after ownership checks was not recorded"
      )

    with subtest("account outside profiles cannot write the audit log"):
      rc, out = server.execute(
        "su -s /bin/sh outsider -c 'echo forged >> /var/log/ssh-guard-audit.log'"
      )
      assert rc != 0, f"outside account could append to the audit log: {out}"
      rc, out = server.execute(
        "su -s /bin/sh outsider -c 'truncate -s 0 /var/log/ssh-guard-audit.log'"
      )
      assert rc != 0, f"outside account could truncate the audit log: {out}"
  '';
}
