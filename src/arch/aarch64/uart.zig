//! PL011 UART0 driver for QEMU `virt` (`0x0900_0000`).
const std = @import("std");
const uconi_srv = @import("kernel_core").uconi_srv;

const uart0_base: usize = 0x0900_0000;

const reg_dr: *volatile u32 = @ptrFromInt(uart0_base + 0x00);
const reg_fr: *volatile u32 = @ptrFromInt(uart0_base + 0x18);
const reg_lcr_h: *volatile u32 = @ptrFromInt(uart0_base + 0x2c);
const reg_cr: *volatile u32 = @ptrFromInt(uart0_base + 0x30);
const reg_imsc: *volatile u32 = @ptrFromInt(uart0_base + 0x38);

const fr_rxfe: u32 = 1 << 4; // Receive FIFO empty
const fr_txff: u32 = 1 << 5; // Transmit FIFO full

pub fn init() void {
    // Mask interrupts (polled mode in single-loop kernel) and enable UART TX/RX.
    // Avoid toggling LCR_H.FEN here so QEMU does not reset its RX holding register
    // when early piped input arrives before kmain().
    reg_imsc.* = 0;
    reg_cr.* = (1 << 0) | (1 << 8) | (1 << 9);
}

pub fn writeByte(b: u8) void {
    if (b == '\n') writeRawByte('\r');
    writeRawByte(b);
}

pub fn writeRawByte(b: u8) void {
    while ((reg_fr.* & fr_txff) != 0) {
        std.atomic.spinLoopHint();
    }
    reg_dr.* = b;
}

pub fn writeAll(data: []const u8) void {
    for (data) |b| writeByte(b);
}

pub fn tryReadByte() ?u8 {
    if ((reg_fr.* & fr_rxfe) != 0) return null;
    return @truncate(reg_dr.* & 0xff);
}

pub fn print(comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, fmt, args) catch buf[0..];
    writeAll(msg);
}

var uart_ctx_dummy: u8 = 0;

fn writeCb(_: *anyopaque, data: []const u8) void {
    writeAll(data);
}

fn tryReadCb(_: *anyopaque) ?u8 {
    return tryReadByte();
}

pub fn charDevice() uconi_srv.CharDevice {
    return .{
        .ctx = &uart_ctx_dummy,
        .writeFn = writeCb,
        .tryReadByteFn = tryReadCb,
        .echo = true,
    };
}
