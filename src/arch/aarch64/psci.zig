//! ARM PSCI (Power State Coordination Interface) for clean QEMU `virt` shutdown.
const psci_system_off: u64 = 0x8400_0008;

pub fn systemOff() noreturn {
    asm volatile ("hvc #0"
        :
        : [fn_id] "{x0}" (psci_system_off),
        : .{ .x1 = true, .x2 = true, .x3 = true, .memory = true }
    );
    while (true) {
        asm volatile ("wfe");
    }
}
