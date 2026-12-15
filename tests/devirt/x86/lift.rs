#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::common::{io::put_u32_at, pe::Pe};
use crate::devirt::x86::{
    codegen::{self, Function},
    graph::{Graph, Start},
    switch::Session,
};
use iced_x86::code_asm::*;

fn host(base: u32) -> Arc<HostImage> {
    let mut data = vec![0; 0x1e00];
    data[..2].copy_from_slice(b"MZ");
    put_u32_at(&mut data, 0x3c, 0x80).unwrap();
    data[0x80..0x84].copy_from_slice(b"PE\0\0");
    data[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
    data[0x86..0x88].copy_from_slice(&4u16.to_le_bytes());
    data[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
    data[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
    for (offset, value) in [(28, base), (36, 0x200), (56, 0x5000), (60, 0x400), (92, 16)] {
        put_u32_at(&mut data, 0x98 + offset, value).unwrap();
    }
    // The raw extent overlaps BSS; an empty header must not split that extent.
    for (index, rva, virtual_size, raw_offset, raw_size) in [
        (0, 0x1000, 0x600, 0x400, 0x1800),
        (1, 0x2000, 0x800, 0, 0),
        (2, 0x1800, 0, 0, 0),
        (3, 0x4000, 0x200, 0x1c00, 0x200),
    ] {
        let at = 0x178 + index * 40;
        for (offset, value) in [
            (8, virtual_size),
            (12, rva),
            (16, raw_size),
            (20, raw_offset),
        ] {
            put_u32_at(&mut data, at + offset, value).unwrap();
        }
    }
    Arc::new(HostImage::from_pe(&Pe::parse(&data).unwrap()).unwrap())
}

fn session(mut code: CodeAssembler, base: u32) -> Session {
    let mut session = Session::synthetic_program(code.assemble(0x1000).unwrap());
    session.initial.host = Some(host(base));
    session
}

fn step(session: &mut Session, state: &mut StateExpressions) {
    let instruction = session.image.instruction(state.cpu.pc).unwrap();
    assert!(
        state
            .step(&mut session.expressions, &session.image, &instruction)
            .unwrap()
            .is_none()
    );
}

#[test]
fn host_mapping_uses_full_section_extents_and_preserves_boundaries() {
    let host = host(0x400000);
    for (rva, size) in [
        (0, 2),
        (0x3fc, 4),
        (0x1000, 4),
        (0x1800, 4),
        (0x1fff, 1),
        (0x2000, 4),
        (0x27ff, 1),
        (0x4000, 4),
    ] {
        assert!(host.contains(rva, size), "{rva:#x}, {size}");
    }
    for (rva, size) in [
        (0, 0),
        (0x3ff, 2),
        (0x800, 4),
        (0x1fff, 2),
        (0x27ff, 2),
        (0x3000, 4),
        (0x4200, 1),
        (0x5000, 1),
        (u32::MAX, 4),
    ] {
        assert!(!host.contains(rva, size), "{rva:#x}, {size}");
    }
}

#[test]
fn constant_host_reads_remain_runtime_loads_for_each_width_and_image_base() {
    for base in [0x400000, 0x1200000] {
        for rva in [0x1100, 0x2200, 0x98 + 56] {
            for size in [1, 2, 4] {
                let mut code = CodeAssembler::new(32).unwrap();
                match size {
                    1 => code.movzx(ebx, byte_ptr(edi)).unwrap(),
                    2 => code.movzx(ebx, word_ptr(edi)).unwrap(),
                    _ => code.mov(ebx, dword_ptr(edi)).unwrap(),
                }
                let mut session = session(code, base);
                let address = base + rva;
                // A static snapshot must not replace a mutable host load.
                session.image.add(address, vec![0xa5; 4]).unwrap();
                let mut state = session.initial.clone();
                state.cpu.registers[7] = Value::constant(address);
                state.registers[7] = session.expressions.constant(address);
                step(&mut session, &mut state);
                let Expr::Load(pointer, width, R::DS, 0) =
                    *session.expressions.node(state.registers[3])
                else {
                    panic!("host read was folded or became a private input");
                };
                assert_eq!(width, size * 8);
                let Expr::Binary(M::Add, image, offset, 32) = *session.expressions.node(pointer)
                else {
                    panic!("host address lost its image identity");
                };
                assert_eq!(*session.expressions.node(image), Expr::ImageBase);
                assert_eq!(session.expressions.value(offset), Some(rva));
                assert_eq!(state.cpu.registers[3].get(), None);
                let mask = match size {
                    1 => 0xff,
                    2 => 0xffff,
                    _ => u32::MAX,
                };
                assert_eq!(state.cpu.registers[3].known & mask, 0);
            }
        }
    }
}

#[test]
fn numeric_overlap_does_not_promote_private_or_unresolved_addresses() {
    let base = 0x400000;
    let address = base + 0x1100;
    for origin in 0..4 {
        let mut code = CodeAssembler::new(32).unwrap();
        code.mov(ebx, dword_ptr(edi)).unwrap();
        let mut session = session(code, base);
        let mut state = session.initial.clone();
        state.cpu.registers[7] = Value::constant(address);
        state.registers[7] = match origin {
            0 => {
                session.expressions.private_range(address, 4);
                session.expressions.intern(Expr::PrivateAddress(address))
            }
            1 => session.expressions.input(7),
            2 => {
                session.expressions.private_range(address, 4);
                session.expressions.constant(address)
            }
            _ => {
                state.host = None;
                session.expressions.constant(address)
            }
        };
        step(&mut session, &mut state);
        assert!(
            !matches!(session.expressions.node(state.registers[3]), Expr::Load(..)),
            "origin {origin}"
        );
        let bytes = state.registers[3];
        assert!(!session.expressions.guest_pointer(bytes));
        assert_eq!(state.cpu.registers[3].get(), None);
    }
    // Explicit ImageBase provenance survives numeric overlap with private data.
    let mut code = CodeAssembler::new(32).unwrap();
    code.mov(ebx, dword_ptr(edi)).unwrap();
    let mut session = session(code, base);
    session.expressions.private_range(address, 4);
    let mut state = session.initial.clone();
    state.cpu.registers[7] = Value::constant(address);
    let image = session.expressions.intern(Expr::ImageBase);
    let offset = session.expressions.constant(0x1100);
    state.registers[7] = session.expressions.binary(M::Add, image, offset, 32);
    step(&mut session, &mut state);
    assert!(matches!(
        session.expressions.node(state.registers[3]),
        Expr::Load(..)
    ));
}

#[test]
fn segment_relative_reads_keep_their_segment_and_offset() {
    let base = 0x400000;
    let address = base + 0x1100;
    let mut code = CodeAssembler::new(32).unwrap();
    code.mov(ebx, dword_ptr(address as u64).fs()).unwrap();
    let mut session = session(code, base);
    let mut state = session.initial.clone();
    step(&mut session, &mut state);
    let Expr::Load(pointer, 32, R::FS, 0) = *session.expressions.node(state.registers[3]) else {
        panic!("segment-relative read changed address space");
    };
    assert_eq!(session.expressions.value(pointer), Some(address));
    assert!(!session.expressions.relocatable(pointer));
}

#[test]
fn host_stores_share_runtime_load_epochs_and_invalidate_overlapping_values() {
    let base = 0x400000;
    let address = base + 0x1100;
    let mut code = CodeAssembler::new(32).unwrap();
    code.mov(eax, dword_ptr(edi)).unwrap();
    code.mov(dword_ptr(edi), ebx).unwrap();
    code.mov(edx, dword_ptr(edi)).unwrap();
    code.mov(byte_ptr(edi + 1), cl).unwrap();
    code.mov(esi, dword_ptr(edi)).unwrap();
    let mut session = session(code, base);
    let mut state = session.initial.clone();
    state.cpu.registers[7] = Value::constant(address);
    state.registers[7] = session.expressions.constant(address);
    step(&mut session, &mut state);
    let before = state.registers[0];
    step(&mut session, &mut state);
    step(&mut session, &mut state);
    assert_eq!(state.registers[2], state.registers[3]);
    step(&mut session, &mut state);
    step(&mut session, &mut state);
    assert!(matches!(
        session.expressions.node(before),
        Expr::Load(_, 32, R::DS, 0)
    ));
    assert!(matches!(
        session.expressions.node(state.registers[6]),
        Expr::Load(_, 32, R::DS, 2)
    ));
    assert_eq!(state.stores.len(), 2);
    assert_eq!((state.stores[0].width, state.stores[0].epoch), (32, 0));
    assert_eq!((state.stores[1].width, state.stores[1].epoch), (8, 1));
    assert!(
        state
            .stores
            .iter()
            .all(|store| session.expressions.relocatable(store.address))
    );
    assert!(!state.words.contains_key(&address));
    assert!(!state.bytes.keys().any(|at| at.wrapping_sub(address) < 4));
}

#[test]
fn lifted_host_accesses_execute_equivalently_after_relocation() {
    const BASE: u32 = 0x400000;
    const RVA: u32 = 0x10000;
    const STACK: u32 = 0x20080000;
    const STOP: u32 = 0x30000000;
    fn instructions(address: u32) -> CodeAssembler {
        let mut code = CodeAssembler::new(32).unwrap();
        code.mov(edi, address).unwrap();
        code.mov(eax, dword_ptr(edi)).unwrap();
        code.mov(dword_ptr(edi), ebx).unwrap();
        code.movzx(ecx, byte_ptr(edi + 1)).unwrap();
        code.mov(word_ptr(edi + 2), dx).unwrap();
        code.mov(esi, dword_ptr(edi)).unwrap();
        code.mov(edi, 0).unwrap();
        code.ret().unwrap();
        code
    }
    let mut graph = Graph::recover_session(
        session(instructions(BASE + 0x1100), BASE),
        Start::Function(0x1000),
    )
    .unwrap();
    crate::devirt::x86::optimize::run(&mut graph).unwrap();
    let program =
        codegen::emit(&[Function::from(&graph)], BASE, RVA, &graph.session.budget).unwrap();
    assert!(!program.relocations.is_empty());
    for delta in [0, 0x1000000] {
        let address = BASE + delta + 0x1100;
        for initial in [0, 0x12345678, u32::MAX] {
            let mut native = program.bytes.clone();
            for &site in &program.relocations {
                let at = (site - RVA) as usize;
                let value = crate::common::io::u32_at(&native, at).unwrap();
                put_u32_at(&mut native, at, value.wrapping_add(delta)).unwrap();
            }
            let original = instructions(address).assemble(0x1000).unwrap();
            let mut results = Vec::new();
            for (pc, bytes) in [(0x1000, original), (BASE + delta + RVA, native)] {
                let mut image = Image::default();
                image.add(pc, bytes).unwrap();
                image.zero(STACK - 0x40000, 0x80000);
                let mut state = State::new(pc, STACK);
                state.registers =
                    [1, 2, 0xfedcba98, 0x10203040, STACK, 5, 6, 7].map(Value::constant);
                state.flags = Value::constant(0x202);
                state.write(&image, STACK, 4, Value::constant(STOP));
                state.write(&image, address, 4, Value::constant(initial));
                while state.pc != STOP {
                    graph
                        .session
                        .budget
                        .check(
                            "synthetic host access execution",
                            format!("{:#x}", state.pc),
                        )
                        .unwrap();
                    let instruction = image.instruction(state.pc).unwrap();
                    assert!(
                        x86::execute(&mut state, &image, &instruction)
                            .unwrap()
                            .is_none()
                    );
                }
                let memory = state.read(&image, address, 4);
                results.push((state.registers, state.flags, memory));
            }
            assert_eq!(results[0], results[1]);
            assert_eq!(results[0].0[0].get(), Some(initial));
            assert_eq!(results[0].2.get(), Some(0xba983040));
        }
    }
}
