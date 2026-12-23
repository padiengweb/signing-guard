#!/bin/bash
# Run tests/test_partition.py in a throwaway virtual machine, for computers whose
# kernel has no disk encryption. The VM sees this computer's files read-only.
# Set OUT to a folder to let the command save files there, as /out.
#   scripts/partition_test_vm.sh FOLDER_WITH_vmlinuz_AND_modules [command to run instead]
# The folder holds an unpacked Ubuntu kernel: boot/vmlinuz-* and lib/modules/*.
set -euo pipefail
kernel=$(realpath "$1"); shift
project=$(realpath "$(dirname "$0")/..")
run=${*:-python3 -m pytest -q -p no:cacheprovider tests/test_partition.py}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{bin,proc,sys,dev,host,rw,root,modules}
cp "$(command -v busybox)" "$work/bin/busybox"
for name in netfs 9pnet 9pnet_virtio 9p overlay dm-crypt; do
  file=$(find "$kernel/lib/modules" -name "$name.ko*" | head -1)
  case $file in *.zst) zstd -dqf "$file" -o "$work/modules/$name.ko";; *) cp "$file" "$work/modules/$name.ko";; esac
done
cat > "$work/init" <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin; export PATH=/bin
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
for m in netfs 9pnet 9pnet_virtio 9p overlay dm-crypt; do insmod /modules/\$m.ko || echo "module \$m failed"; done
mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=512000,cache=loose host /host
mount -t tmpfs t /rw; mkdir -p /rw/up /rw/work
mount -t overlay -o lowerdir=/host,upperdir=/rw/up,workdir=/rw/work o /root
for d in proc sys dev; do mount --bind /\$d /root/\$d; done
mkdir -p /root/dev/shm; mount -t tmpfs t /root/dev/shm; mount -t tmpfs t /root/run; mount -t tmpfs t /root/tmp
mkdir -p /root/out; mount -t 9p -o trans=virtio,version=9p2000.L out /root/out 2>/dev/null
ip link set lo up
chroot /root /usr/bin/env -i HOME=/root PATH=$PATH PYTHONDONTWRITEBYTECODE=1 GUARD_CHROME=${GUARD_CHROME:-} \
  /bin/bash -c 'cd $project && $run; echo "exit code \$?"'
poweroff -f
EOF
chmod +x "$work/init"
(cd "$work" && find . | cpio -o -H newc --quiet | gzip -1) > "$work.gz"
share=(); [ -n "${OUT:-}" ] && share=(-virtfs "local,path=$(realpath "$OUT"),mount_tag=out,security_model=none")
# Software emulation draws Chrome's text wrongly with newer CPU features, so use an older model.
accel=tcg,thread=multi cpu=Nehalem; [ -w /dev/kvm ] && accel=kvm cpu=host
qemu-system-x86_64 -accel "$accel" -cpu "$cpu" -smp 4 -m 3000 -nographic -no-reboot -nic none \
  -kernel "$(ls "$kernel"/boot/vmlinuz-* | head -1)" -initrd "$work.gz" -append "console=ttyS0 quiet panic=1" \
  -virtfs local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap "${share[@]}"
rm -f "$work.gz"
