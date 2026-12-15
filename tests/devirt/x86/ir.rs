#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

#[test]
fn guest_pointer_annotations_are_idempotent_through_address_arithmetic() {
    let mut arena = Expressions::default();
    let input = arena.input(7);
    let pointer = arena.intern(Expr::GuestPointer(input));
    assert_ne!(input, pointer);
    assert_eq!(arena.intern(Expr::GuestPointer(pointer)), pointer);
    let offset = arena.constant(12);
    let address = arena.binary(Mnemonic::Add, pointer, offset, 32);
    assert_eq!(arena.intern(Expr::GuestPointer(address)), address);
    let base = arena.intern(Expr::ImageBase);
    let image = arena.binary(Mnemonic::Add, base, offset, 32);
    assert_eq!(arena.intern(Expr::GuestPointer(image)), image);
    let private = arena.intern(Expr::PrivateAddress(0x20000100));
    assert!(!arena.guest_pointer(private));
    assert_eq!(arena.value(private), None);
}

#[test]
fn pointer_annotations_preserve_load_epochs_and_private_input_identity() {
    let mut arena = Expressions::default();
    let input = arena.input(0x80001234);
    let pointer = arena.intern(Expr::GuestPointer(input));
    let pointer = arena.intern(Expr::GuestPointer(pointer));
    assert_eq!(*arena.node(pointer), Expr::GuestPointer(input));
    assert_eq!(*arena.node(input), Expr::Input(0x80001234));
    let before = arena.intern(Expr::Load(pointer, 32, iced_x86::Register::FS, 0));
    let after = arena.intern(Expr::Load(pointer, 32, iced_x86::Register::FS, 1));
    assert_ne!(before, after);
    assert_eq!(
        *arena.node(after),
        Expr::Load(pointer, 32, iced_x86::Register::FS, 1)
    );
}
