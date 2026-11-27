"""nos/vendor/device_manager.py

Applies configuration snippets to network devices (Cisco IOS, Juniper Junos)
using Netmiko or Scrapli, captures running-config and export-completeness
configurations, and handles interface flaps.
"""

import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    from netmiko import ConnectHandler
    HAS_NETMIKO = True
except ImportError:
    HAS_NETMIKO = False

try:
    from scrapli.driver.core import IOSXEDriver, JunosDriver
    HAS_SCRAPLI = True
except ImportError:
    HAS_SCRAPLI = False


class DeviceManager:
    """Manages configuration and command execution for Cisco IOS and Juniper Junos."""

    def __init__(
        self,
        vendor: str,  # 'ios' or 'junos'
        host: str = "127.0.0.1",
        port: int = 22,
        username: str = "admin",
        password: str = "cisco123",
        secret: str = "lab-enable-secret",
        timeout: int = 15,
    ):
        self.vendor = vendor.lower()
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.secret = secret
        self.timeout = timeout

    def _get_netmiko_device_type(self) -> str:
        if self.vendor in ("ios", "cisco", "cisco_ios"):
            return "cisco_ios"
        elif self.vendor in ("junos", "juniper", "juniper_junos"):
            return "juniper_junos"
        else:
            raise ValueError(f"Unsupported vendor: {self.vendor}")

    def apply_config_lines(self, config_lines: List[str]) -> bool:
        """Applies a list of configuration lines to the device."""
        if not HAS_NETMIKO and not HAS_SCRAPLI:
            raise RuntimeError("Neither Netmiko nor Scrapli is installed.")

        if HAS_NETMIKO:
            device = {
                "device_type": self._get_netmiko_device_type(),
                "host": self.host,
                "port": self.port,
                "username": self.username,
                "password": self.password,
                "secret": self.secret,
                "timeout": self.timeout,
            }
            try:
                with ConnectHandler(**device) as net_connect:
                    if self.vendor in ("ios", "cisco", "cisco_ios"):
                        net_connect.enable()
                        net_connect.send_config_set(config_lines)
                        net_connect.save_config()
                    elif self.vendor in ("junos", "juniper", "juniper_junos"):
                        net_connect.send_config_set(config_lines)
                        net_connect.commit()
                return True
            except Exception as e:
                print(f"[DeviceManager] Failed to apply config via Netmiko: {e}", file=sys.stderr)
                return False

        elif HAS_SCRAPLI:
            try:
                if self.vendor in ("ios", "cisco", "cisco_ios"):
                    driver = IOSXEDriver(
                        host=self.host,
                        port=self.port,
                        auth_username=self.username,
                        auth_password=self.password,
                        auth_secondary=self.secret,
                        auth_strict_key=False,
                    )
                    with driver as conn:
                        conn.acquire_priv("privilege_exec")
                        conn.send_configs(config_lines)
                else:
                    driver = JunosDriver(
                        host=self.host,
                        port=self.port,
                        auth_username=self.username,
                        auth_password=self.password,
                        auth_strict_key=False,
                    )
                    with driver as conn:
                        conn.send_configs(config_lines)
                return True
            except Exception as e:
                print(f"[DeviceManager] Failed to apply config via Scrapli: {e}", file=sys.stderr)
                return False

        return False

    def capture_running_config(self) -> str:
        """Captures standard exported configuration text."""
        cmd = "show running-config" if self.vendor in ("ios", "cisco", "cisco_ios") else "show configuration"
        return self._send_command(cmd)

    def capture_all_config(self) -> str:
        """Captures full running-config including defaults for A5 completeness check."""
        cmd = "show running-config all" if self.vendor in ("ios", "cisco", "cisco_ios") else "show configuration | display inheritance defaults"
        return self._send_command(cmd)

    def flap_interface(self, interface: str) -> bool:
        """Flaps an interface to trigger a link-status syslog event."""
        if self.vendor in ("ios", "cisco", "cisco_ios"):
            cmds = [
                f"interface {interface}",
                "shutdown",
                "no shutdown",
            ]
            return self.apply_config_lines(cmds)
        else:
            cmds_down = [f"set interfaces {interface} disable"]
            self.apply_config_lines(cmds_down)
            time.sleep(1)
            cmds_up = [f"delete interfaces {interface} disable"]
            return self.apply_config_lines(cmds_up)

    def _send_command(self, cmd: str) -> str:
        if HAS_NETMIKO:
            device = {
                "device_type": self._get_netmiko_device_type(),
                "host": self.host,
                "port": self.port,
                "username": self.username,
                "password": self.password,
                "secret": self.secret,
                "timeout": self.timeout,
            }
            with ConnectHandler(**device) as conn:
                if self.vendor in ("ios", "cisco", "cisco_ios"):
                    conn.enable()
                return conn.send_command(cmd)
        elif HAS_SCRAPLI:
            if self.vendor in ("ios", "cisco", "cisco_ios"):
                driver = IOSXEDriver(
                    host=self.host,
                    port=self.port,
                    auth_username=self.username,
                    auth_password=self.password,
                    auth_secondary=self.secret,
                    auth_strict_key=False,
                )
                with driver as conn:
                    conn.acquire_priv("privilege_exec")
                    resp = conn.send_command(cmd)
                    return resp.result
            else:
                driver = JunosDriver(
                    host=self.host,
                    port=self.port,
                    auth_username=self.username,
                    auth_password=self.password,
                    auth_strict_key=False,
                )
                with driver as conn:
                    resp = conn.send_command(cmd)
                    return resp.result
        raise RuntimeError("No driver available")
