# 2026-09-02 11:30:00 by RouterOS 7.12.1
# software id = 4K2M-991A
#
# model = CCR2004-1G-12S+2XS
# serial number = E9102837465A
/interface ethernet
set [ find default-name=ether1 ] comment="WAN-Primary" name=ether1
set [ find default-name=sfp-sfpplus1 ] comment="Core-LAN" name=sfp-plus1
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set ssh disabled=no port=22
set www-ssl certificate=web-cert disabled=no port=443
set api disabled=yes
set winbox disabled=no
set api-ssl disabled=yes
/system identity
set name="MikroTik-CCR2004"
/system note
set note="AUTHORIZED PERSONNEL ONLY - NO PUBLIC ACCESS" show-at-login=yes
/system logging action
add name=remote target=remote remote=10.10.10.50 remote-port=514
/snmp
set contact="noc@enterprise.com" enabled=yes location="Rack-B12"
/snmp community
set [ find default=yes ] name=public_ro read-access=yes security=none
/system ntp client
set enabled=yes
/system ntp client servers
add address=10.10.10.10
