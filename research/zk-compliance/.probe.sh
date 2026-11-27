echo "K=$(uname -r)"; ls -l /dev/kvm 2>&1; id; sudo -n true 2>&1 && echo SUDO_OK
zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_IMA=|CONFIG_TCG_TPM=|CONFIG_KVM" ; ls /sys/kernel/security 2>&1
command -v qemu-system-x86_64; ls ~/nos/root/usr/bin | grep -E "swtpm|tpm2$|qemu" | head
ls ~/.risc0 2>&1 | head; nproc
