{ lib, writeShellApplication, cmld }:

let
  mkApp = name: text: {
    type = "app";
    program = lib.getExe (writeShellApplication {
      inherit name text;
    });
  };
in
{
  start-cmld = mkApp "cmld-starter" ''
    if systemctl list-unit-files cmld.socket &>/dev/null; then
      systemctl -q stop cmld.service
      systemctl -q stop cmld.socket
    fi

    systemd-run --unit=cmld --collect \
      --socket-property=FileDescriptorName=cml-control \
      --socket-property=ListenStream=/run/socket/cml-control \
      --socket-property=Accept=no \
      --socket-property=RemoveOnStop=yes \
      ${lib.getExe cmld}
  '';

  stop-cmld = mkApp "cmld-stopper" ''
    systemctl -q stop cmld.service
    systemctl -q stop cmld.socket
  '';

  install-config = mkApp "cml-install-config" ''
    usage() {
      echo "Usage: cml-install-config [--force]" >&2
      echo "Install the default CML configuration to /etc/cml." >&2
      echo "  --force  overwrite existing configuration files" >&2
    }

    force=0
    case "''${1:-}" in
      "") ;;
      -f|--force) force=1 ;;
      -h|--help) usage; exit 0 ;;
      *) usage; exit 1 ;;
    esac

    if [ "$(id -u)" -ne 0 ]; then
      exec sudo -- "$0" "$@"
    fi

    install -d -m 0755 /etc/cml /var/lib/cml /var/log/cml

    if [ -e /etc/cml/device.conf ] && [ "$force" -eq 0 ]; then
      echo "/etc/cml/device.conf already exists, skipping (use --force to overwrite)"
    else
      install -m 0644 ${cmld}/etc/cml/device.conf /etc/cml/device.conf
      echo "installed /etc/cml/device.conf"
    fi
  '';
}
