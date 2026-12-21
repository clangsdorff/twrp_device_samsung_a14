#!/system/bin/sh
ROM=/rom

# mounts the logical partition $1 on $2, succeeds only if the check $3 then passes
mount_logical() {
    "$3" && return 0
    mkdir -p "$2" 2>/dev/null
    for dev in "/dev/block/mapper/$1" "/dev/block/mapper/$1_a" "/dev/block/mapper/$1_b"; do
        [ -e "${dev}" ] || continue
        for fs in erofs ext4; do
            mount -t "${fs}" -o ro "${dev}" "$2" 2>/dev/null || continue
            "$3" && return 0
            umount "$2" 2>/dev/null
        done
    done
    return 1
}

rom_mounted() {
    [ -e "${ROM}/system/bin/servicemanager" ] && [ -e "${ROM}/system/bin/bootstrap/linker64" ]
}
rom_mount() { mount_logical system "${ROM}" rom_mounted; }

vendor_mounted() { [ -e /vendor/bin/tzdaemon ]; }
vendor_mount() { mount_logical vendor /vendor vendor_mounted; }

first_existing() {
    for f in "$@"; do
        [ -e "${f}" ] && echo "${f}" && return 0
    done
    return 1
}

# stock, .samsung (LineageOS vendors) and .teegris names; an unmatched pattern stays literal and is skipped
HW=/vendor/bin/hw
keymint_bin() {
    first_existing "${HW}/android.hardware.security.keymint-service" "${HW}"/android.hardware.security.keymint-service.*
}
gatekeeper_bin() {
    first_existing "${HW}"/android.hardware.gatekeeper-service* "${HW}"/android.hardware.gatekeeper@1.0-service*
}

# a device whose firmware cannot run the stack overrides this
vendor_supported() { return 0; }
[ -e /system/bin/vendor_supported.sh ] && . /system/bin/vendor_supported.sh
