{ self, pkgs }:

let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) system;
  sshGuardModule = import ../modules/nixos/ssh-guard.nix { inherit self; };
  auditLogPath = "/var/log/ssh-guard-audit.log";

  evalSystem =
    extraModules:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit system;
      modules = [
        sshGuardModule
        {
          services.openssh.enable = true;
          services.ssh-guard = {
            enable = true;
            package = self.packages.${system}.default;
            settings = {
              global.audit_log = auditLogPath;
              roots = [ "/var/log" ];
            };
          };
          users.users.testuser = {
            isNormalUser = true;
            extraGroups = [ "wheel" ];
          };
        }
      ]
      ++ extraModules;
    }).config;

  withProfile = {
    services.ssh-guard.profiles.main.users = [ "testuser" ];
  };

  defaultConfig = evalSystem [ withProfile ];
  noProfileConfig = evalSystem [ ];
  optOutConfig = evalSystem [
    withProfile
    { services.ssh-guard.manageAuditLog = false; }
  ];
  customConfig = evalSystem [
    withProfile
    {
      services.ssh-guard.auditLog = {
        user = "sshd";
        group = "adm";
        mode = "0660";
        appendOnly = false;
      };
    }
  ];
  ghostConfig = evalSystem [
    { services.ssh-guard.profiles.main.users = [ "ghost" ]; }
  ];
  alreadyGroupedConfig = evalSystem [
    {
      services.ssh-guard.profiles.main.users = [ "grouper" ];
      users.users.grouper = {
        isNormalUser = true;
        extraGroups = [ "ssh-guard" ];
      };
    }
  ];

  defaultRules = defaultConfig.systemd.tmpfiles.rules;
  noProfileRules = noProfileConfig.systemd.tmpfiles.rules;
  optOutRules = optOutConfig.systemd.tmpfiles.rules;
  customRules = customConfig.systemd.tmpfiles.rules;

  check = condition: message: if condition then true else throw message;

  assertions = [
    (check (lib.elem "f ${auditLogPath} 0620 root ssh-guard -" defaultRules) "default rules must create the audit log as 0620 root:ssh-guard")
    (check (lib.elem "h ${auditLogPath} - - - - +a" defaultRules) "default rules must set the append-only attribute on the audit log")
    (check (lib.elem "wheel" defaultConfig.users.users.testuser.extraGroups) "existing extraGroups must be preserved")
    (check (defaultConfig.users.groups ? ssh-guard) "the ssh-guard group must be created")
    (check (lib.elem "testuser" defaultConfig.users.groups.ssh-guard.members) "profile users must be listed in the ssh-guard group members")
    (check (
      lib.count (u: u == "grouper") alreadyGroupedConfig.users.groups.ssh-guard.members == 1
    ) "a user already carrying the group in extraGroups must not be listed twice")
    (check (lib.elem "f ${auditLogPath} 0620 root ssh-guard -" noProfileRules) "rules must still be generated when no profile users are configured")
    (check (
      noProfileConfig.users.groups ? ssh-guard
    ) "the ssh-guard group must be created even without profile users")
    (check (
      noProfileConfig.users.groups.ssh-guard.members == [ ]
    ) "the ssh-guard group must stay empty without profile users")
    (check (
      !lib.any (rule: lib.hasInfix auditLogPath rule) optOutRules
    ) "manageAuditLog = false must emit no tmpfiles rule for the audit log path")
    (check (
      !(optOutConfig.users.groups ? ssh-guard)
    ) "manageAuditLog = false must not create the ssh-guard group")
    (check (
      !lib.elem "ssh-guard" optOutConfig.users.users.testuser.extraGroups
    ) "manageAuditLog = false must not add users to the ssh-guard group")
    (check (lib.elem "f ${auditLogPath} 0660 sshd adm -" customRules) "auditLog options must override user, group, and mode")
    (check (
      !lib.any (rule: lib.hasInfix auditLogPath rule && lib.hasPrefix "h " rule) customRules
    ) "appendOnly = false must not emit an h rule for the audit log path")
    (check (
      !(customConfig.users.groups ? ssh-guard)
    ) "a custom audit log group must not create the ssh-guard group")
    (check (
      !lib.elem "ssh-guard" customConfig.users.users.testuser.extraGroups
    ) "a custom audit log group must not add users to the ssh-guard group")
    (check (lib.any (
      w: lib.hasInfix "ghost" w
    ) ghostConfig.warnings) "an undeclared profile user must still trigger the missingUsers warning")
    (check (
      !(ghostConfig.users.users ? ghost)
    ) "an undeclared profile user must not get a synthetic users.users entry")
    (check (
      !lib.elem "ghost" ghostConfig.users.groups.ssh-guard.members
    ) "an undeclared profile user must not be listed in the ssh-guard group")
    (check (
      !lib.any (a: !a.assertion && lib.hasInfix "ghost" a.message) ghostConfig.assertions
    ) "an undeclared profile user must not fail a NixOS assertion")
    (check (
      !lib.any (a: !a.assertion && lib.hasInfix "users.users" a.message) ghostConfig.assertions
    ) "an undeclared profile user must not fail a users.users assertion")
  ];
in
lib.seq (builtins.all (x: x) assertions) (
  pkgs.runCommandLocal "ssh-guard-module-eval" { } ''
    echo "ssh-guard module evaluation checks passed" > "$out"
  ''
)
