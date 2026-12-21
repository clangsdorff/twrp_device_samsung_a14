#!/system/bin/sh
. /system/bin/rom_mount.sh

TEE_SERVICES="tee-gatekeeper tee-keymint tee-tzts tee-tzdaemon tee-servicemanager"

gatekeeper_kind() {
    case "$(gatekeeper_bin)" in
        *@1.0*) echo hidl ;;
        ?*) echo aidl ;;
    esac
}

# libbinder waits forever for a context manager that is not there
registered() { timeout 3 /system/bin/hal_run.sh "${ROM}/system/bin/service" check "$1" 2>/dev/null | grep -q ": found"; }

wait_prop() {
    n=0
    while [ "${n}" -lt "$3" ]; do
        [ "$(getprop "$1")" = "$2" ] && return 0
        n=$((n + 1))
        sleep 0.1
    done
    return 1
}

wait_service() {
    n=0
    while [ "${n}" -lt "$3" ]; do
        registered "$1" && return 0
        [ "$(getprop "init.svc.$2")" = running ] || return 1
        n=$((n + 1))
        sleep 0.2
    done
    return 1
}

# starts the daemon $1 and waits up to $3 tenths of a second for its readiness property $2. The property
# outlives the daemon, so a Ready left from the last run would pass before the new one is up
start_daemon() {
    setprop "$2" ""
    setprop ctl.restart "$1"
    wait_prop "$2" Ready "$3"
    rc=$?
    echo "$1: $(getprop "$2")"
    return "${rc}"
}

# starts the binder service $1 and waits up to $3 fifths of a second for its interface $2
start_hal() {
    setprop ctl.restart "$1"
    if wait_service "$2" "$1" "$3"; then
        echo "$1: registered"
    else
        echo "$1: MISSING"
        return 1
    fi
}

# libvintf 4.0 rejects the vendor manifest whole over its version 8.0 and the radio HALs' <version>202404</version>.
# The bind also keeps /vendor busy: the recovery mounts it on its own while it starts and unmounts whatever is there when done
vendor_pin() {
grep -q ' /vendor/etc/vintf ' /proc/mounts && [ -e /vendor/bin/tzdaemon ] && return 0
umount /vendor/etc/vintf 2>/dev/null
vendor_mount || return 1
rm -rf /tmp/vintf
mkdir -p /tmp/vintf/manifest
cat > /tmp/vintf/manifest.xml <<'XML'
<manifest version="1.0" type="device" target-level="6">
XML
if [ "$(gatekeeper_kind)" = aidl ]; then
cat >> /tmp/vintf/manifest.xml <<'XML'
    <hal format="aidl">
        <name>android.hardware.gatekeeper</name>
        <fqname>IGatekeeper/default</fqname>
    </hal>
XML
else
cat >> /tmp/vintf/manifest.xml <<'XML'
    <hal format="hidl" override="true">
        <name>android.hardware.gatekeeper</name>
        <transport>hwbinder</transport>
        <fqname>@1.0::IGatekeeper/default</fqname>
    </hal>
XML
fi
cat >> /tmp/vintf/manifest.xml <<'XML'
    <hal format="aidl" override="true">
        <name>android.hardware.security.keymint</name>
        <version>2</version>
        <fqname>IKeyMintDevice/default</fqname>
    </hal>
    <hal format="aidl">
        <name>android.hardware.security.keymint</name>
        <version>2</version>
        <fqname>IRemotelyProvisionedComponent/default</fqname>
    </hal>
    <hal format="aidl" override="true">
        <name>android.hardware.security.secureclock</name>
        <fqname>ISecureClock/default</fqname>
    </hal>
    <hal format="aidl" override="true">
        <name>android.hardware.security.sharedsecret</name>
        <fqname>ISharedSecret/default</fqname>
    </hal>
    <hal format="aidl">
        <name>vendor.samsung.hardware.keymint</name>
        <version>2</version>
        <fqname>ISehKeyMintExtension/default</fqname>
    </hal>
    <hal format="aidl">
        <name>vendor.samsung.hardware.keymint</name>
        <version>2</version>
        <fqname>ISehKeyMintFactory/default</fqname>
    </hal>
</manifest>
XML
sed -e 's/version="8.0"/version="1.0"/g' -e 's/level="[0-9]*"/level="6"/g' \
    /vendor/etc/vintf/compatibility_matrix.xml > /tmp/vintf/compatibility_matrix.xml 2>/dev/null
chmod -R 755 /tmp/vintf
mount -o bind /tmp/vintf /vendor/etc/vintf && [ -e /vendor/bin/tzdaemon ]
}

# the recovery maps every logical partition at once, so a vendor missing once system is there never comes;
# twrp.fstab.done is set once the recovery is past its fstab, which mounts /vendor and unmounts it again
vendor_ready() {
n=0
while [ "${n}" -lt 300 ]; do
    [ -e /dev/block/mapper/system ] && [ "$(getprop twrp.fstab.done)" = 1 ] && break
    n=$((n + 1))
    sleep 0.1
done

vendor_mount
if ! vendor_supported; then
    echo "vendor is not supported, skipping decryption"
    umount /vendor 2>/dev/null
    return 1
fi
missing=""
for b in /vendor/bin/tzdaemon /vendor/bin/tzts_daemon; do
    [ -e "${b}" ] || missing="${missing} ${b}"
done
[ -n "$(keymint_bin)" ] || missing="${missing} keymint"
[ -n "$(gatekeeper_bin)" ] || missing="${missing} gatekeeper"
if [ -n "${missing}" ]; then
    echo "vendor is missing:${missing}"
    echo "skipping decryption"
    umount /vendor 2>/dev/null
    return 1
fi

n=0
until vendor_pin; do
    n=$((n + 1))
    if [ "${n}" -ge 50 ]; then
        echo "vendor cannot be kept mounted"
        umount /vendor/etc/vintf 2>/dev/null
        umount /vendor 2>/dev/null
        return 1
    fi
    sleep 0.1
done
}

stack_up() {
need_gk="$1"
rom_mount
echo "rom: $(rom_mounted && echo yes || echo no) vendor: $([ -e /vendor/bin/tzdaemon ] && echo yes || echo no)"
rom_mounted || return 1

cp -f "${ROM}/system/etc/selinux/plat_service_contexts" /plat_service_contexts 2>/dev/null
chmod 644 /plat_service_contexts 2>/dev/null

mkdir -p /mnt/vendor/efs 2>/dev/null
mount | grep -q ' /mnt/vendor/efs ' ||
    mount -t ext4 /dev/block/bootdevice/by-name/efs /mnt/vendor/efs 2>/dev/null
mkdir -p /mnt/vendor/efs/tee /dev/socket/iwt/ca 2>/dev/null
chmod 0770 /dev/socket/iwt /dev/socket/iwt/ca 2>/dev/null

# /odm/etc -> /vendor/odm/etc -> /odm is a symlink loop, and libvintf fails the whole device manifest on it
if [ -L /odm/etc ]; then
    rm -f /odm/etc
    mkdir -p /odm/etc/vintf
fi

SYS_BP="${ROM}/system/build.prop"
VEN_BP=/vendor/build.prop

# copies the first of the keys $3... that the build.prop $2 has into the property $1
prop_copy() {
    prop="$1" file="$2"
    shift 2
    for key in "$@"; do
        v=$(grep -m1 "^${key}=" "${file}" 2>/dev/null | cut -d= -f2-)
        [ -n "${v}" ] && /system/bin/resetprop "${prop}" "${v}" 2>/dev/null && return 0
    done
}

# KeyMint refuses a key created under a newer OS than the one the recovery reports, and the
# TA takes its slow eng path unless the fingerprint parses as a user build
prop_copy ro.build.version.release "${SYS_BP}" ro.build.version.release
prop_copy ro.build.version.security_patch "${SYS_BP}" ro.build.version.security_patch
prop_copy ro.build.type "${SYS_BP}" ro.system.build.type
prop_copy ro.build.tags "${SYS_BP}" ro.system.build.tags
# incremental zips assert ro.build.fingerprint, which differs from the system one on a spoofed rom
prop_copy ro.build.fingerprint "${SYS_BP}" ro.build.fingerprint ro.system.build.fingerprint
prop_copy ro.vendor.build.security_patch "${VEN_BP}" ro.vendor.build.security_patch

echo "props: release=$(getprop ro.build.version.release) type=$(getprop ro.build.type)"

# the 12.1 servicemanager fails addService from the firmware HALs, so /dev/binder goes to the firmware's own
setprop ctl.stop servicemanager
n=0
while [ "${n}" -lt 20 ] && [ "$(getprop init.svc.servicemanager)" = running ]; do
    n=$((n + 1))
    sleep 0.1
done
setprop ctl.restart tee-servicemanager
wait_prop init.svc.tee-servicemanager running 100
setprop servicemanager.ready true
echo "servicemanager: $(getprop init.svc.tee-servicemanager)"
[ "$(getprop init.svc.tee-servicemanager)" = running ] || return 1

start_daemon tee-tzdaemon vendor.tzdaemon 150 || return 1
start_daemon tee-tzts vendor.tzts_daemon 100 || return 1
start_hal tee-keymint android.hardware.security.keymint.IKeyMintDevice/default 100 || return 1

[ "${need_gk}" = gatekeeper ] || return 0
if [ "$(gatekeeper_kind)" = aidl ]; then
    start_hal tee-gatekeeper android.hardware.gatekeeper.IGatekeeper/default 50 || return 1
else
    setprop ctl.restart hwservicemanager
    wait_prop init.svc.hwservicemanager running 50
    setprop ctl.restart tee-gatekeeper
    wait_prop init.svc.tee-gatekeeper running 50
    sleep 0.5
    echo "gatekeeper: $(getprop init.svc.tee-gatekeeper)"
fi
return 0
}

stack_log() {
    echo "----- log -----"
    logcat -d 2>/dev/null | grep -iE 'keymint|gatekeeper|langsdorff_decrypt|teegris|tzdaemon|servicemanager|vintf' | tail -60
}

# every one of these holds /vendor or /rom open and the recovery cannot flash a zip
# while they do; the fscrypt keys stay in the kernel keyring once installed
stack_down() {
for s in ${TEE_SERVICES}; do
    setprop ctl.stop "${s}"
done
n=0
while [ "${n}" -lt 20 ]; do
    alive=0
    for s in ${TEE_SERVICES}; do
        [ "$(getprop "init.svc.${s}")" = running ] && alive=1 && break
    done
    [ "${alive}" = 0 ] && break
    n=$((n + 1))
    sleep 0.1
done

# tzdaemon runs as root here, the firmware's cannot open what this one created and gatekeeper
# then rejects every credential; the recovery policy also leaves it unlabeled. The top
# directories come from the firmware's init, so they carry its owner and label.
for d in /data/vendor/tee /mnt/vendor/efs/tee; do
    [ -d "${d}" ] || continue
    owner=$(stat -c %u:%g "${d}")
    label=$(stat -c %C "${d}")
    [ "${owner}" = 0:0 ] && continue
    case "${label}" in *unlabeled*|"") continue ;; esac
    chown -R "${owner}" "${d}"
    chcon -R "${label}" "${d}"
done

for m in /vendor/etc/vintf /mnt/vendor/efs /vendor "${ROM}"; do
    umount "${m}" 2>/dev/null
done
echo "stack down, /vendor and /rom still mounted: $(grep -cE ' /vendor | /rom ' /proc/mounts)"
}
