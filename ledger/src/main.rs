//! Research signer for deterministic, publicly known keys on the Ledger Nano S Plus.

#![no_std]
#![no_main]
// A bench build serves only the bench commands, so the fixture signer goes unused.
#![cfg_attr(feature = "bench", allow(dead_code, unreachable_code))]

mod address;
mod fixture;
mod scheme;
mod sign;

use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::{self, init_comm, ApduHeader, Command, Reply, StatusWords};
use ledger_device_sdk::nbgl::{NbglGlyph, NbglHomeAndSettings};
use sign::{Signer, CHUNK_BYTES, LEAF_PAGE_BYTES};

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

extern crate alloc;

ledger_device_sdk::define_comm!(COMM);

#[repr(u16)]
#[derive(Clone, Copy, PartialEq)]
pub enum AppSW {
    /// The command does not fit the current state: no key, a key still being set up,
    /// or no signature started.
    NotReady = 0x6985,
    WrongP1P2 = 0x6A86,
    InsNotSupported = 0x6D00,
    BadCachePath = 0x6A80,
    CommError = 0x6F00,
    WrongApduLength = StatusWords::BadLen as u16,
    Ok = 0x9000,
}

impl From<AppSW> for Reply {
    fn from(sw: AppSW) -> Reply {
        Reply(sw as u16)
    }
}

impl From<io::CommError> for AppSW {
    fn from(_e: io::CommError) -> Self {
        AppSW::CommError
    }
}

/// Commands, all with CLA 0xE0.
pub enum Instruction {
    Nop,
    Next,
    Setup,
    UpperSiblings,
    TopLeaves,
    PublicKey,
    Start,
    TopPath { more: bool },
    Fill(u8),
    CachedPath(u8),
    LeafPage(u8),
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    fn try_from(value: ApduHeader) -> Result<Self, Self::Error> {
        match (value.ins, value.p1, value.p2) {
            (0x29, layer @ 0..=1, 0) => Ok(Instruction::Fill(layer)),
            (0x2a, layer @ 0..=1, 0) => Ok(Instruction::CachedPath(layer)),
            (0x2b, page @ 0..=10, 0) => Ok(Instruction::LeafPage(page)),
            (0x03, 0, 0) => Ok(Instruction::Nop),
            (0x21, 0, 0) => Ok(Instruction::Next),
            (0x24, 0, 0) => Ok(Instruction::Setup),
            (0x25, 0, 0) => Ok(Instruction::Start),
            (0x26, part @ 0..=1, 0) => Ok(Instruction::TopPath { more: part == 1 }),
            (0x2c, 0, 0) => Ok(Instruction::UpperSiblings),
            (0x27, 0, 0) => Ok(Instruction::TopLeaves),
            (0x28, 0, 0) => Ok(Instruction::PublicKey),
            (0x03 | 0x21 | 0x24..=0x2c, _, _) => Err(AppSW::WrongP1P2),
            _ => Err(AppSW::InsNotSupported),
        }
    }
}

fn home() -> NbglHomeAndSettings {
    #[cfg(target_os = "nanosplus")]
    const GLYPH: NbglGlyph =
        NbglGlyph::from_include(include_gif!("glyphs/home_nano_nbgl.png", NBGL));
    #[cfg(target_os = "flex")]
    const GLYPH: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/crab_64x64.gif", NBGL));

    let home = NbglHomeAndSettings::new().glyph(&GLYPH).infos(
        "ZPQ 7812 Test",
        env!("CARGO_PKG_VERSION"),
        "Valar Group",
    );
    #[cfg(feature = "bench")]
    let home = home.tagline("Bonsai bench, run from the computer over USB.");
    home
}

#[no_mangle]
extern "C" fn sample_main(_arg0: u32) {
    let comm = init_comm(&COMM);
    comm.set_expected_cla(0xe0);

    let mut home = home();
    home.show_and_return();

    #[cfg(feature = "bench")]
    scheme::bench::serve(comm);

    let mut signer = Signer::new();

    loop {
        let command = comm.next_command();
        let ins = match command.decode::<Instruction>() {
            Ok(ins) => ins,
            Err(sw) => {
                let _ = comm.send(&[], sw);
                continue;
            }
        };
        match handle_apdu(command, ins, &mut signer) {
            Ok(reply) => {
                let _ = reply.send(AppSW::Ok);
            }
            Err(sw) => {
                let _ = comm.send(&[], sw);
            }
        }
    }
}

fn handle_apdu<'a>(
    command: Command<'a>,
    ins: Instruction,
    signer: &mut Signer,
) -> Result<io::CommandResponse<'a>, AppSW> {
    if matches!(
        ins,
        Instruction::Nop
            | Instruction::Next
            | Instruction::UpperSiblings
            | Instruction::TopLeaves
            | Instruction::PublicKey
            | Instruction::Fill(_)
            | Instruction::LeafPage(_)
    ) && !command.get_data().is_empty()
    {
        return Err(AppSW::WrongApduLength);
    }
    match ins {
        Instruction::Nop => Ok(command.into_response()),
        Instruction::Next => {
            let mut chunk = [0u8; CHUNK_BYTES];
            let len = signer.next_chunk(&mut chunk).ok_or(AppSW::NotReady)?;
            let mut response = command.into_response();
            response.append(&chunk[..len])?;
            Ok(response)
        }
        Instruction::UpperSiblings => {
            let mut response = command.into_response();
            response.append(&signer.upper_siblings().ok_or(AppSW::NotReady)?)?;
            Ok(response)
        }
        Instruction::Setup => {
            let iteration = iteration(command.get_data())?;
            signer.begin_setup(iteration);
            Ok(command.into_response())
        }
        Instruction::TopLeaves => {
            let mut page = [0u8; LEAF_PAGE_BYTES];
            let len = signer.top_leaf_page(&mut page).ok_or(AppSW::NotReady)?;
            let mut response = command.into_response();
            response.append(&page[..len])?;
            Ok(response)
        }
        Instruction::PublicKey => {
            let public_key = signer.public_key().ok_or(AppSW::NotReady)?;
            let mut response = command.into_response();
            response.append(&public_key)?;
            Ok(response)
        }
        Instruction::Start => {
            let iteration = iteration(command.get_data())?;
            let index = signer.start(iteration).ok_or(AppSW::NotReady)?;
            let mut response = command.into_response();
            response.append(&index.to_be_bytes())?;
            Ok(response)
        }
        Instruction::TopPath { more } => {
            if !signer.top_path(command.get_data(), more) {
                return Err(AppSW::BadCachePath);
            }
            Ok(command.into_response())
        }
        Instruction::Fill(layer) => {
            let (entry, length) = signer.fill_cache(layer).ok_or(AppSW::BadCachePath)?;
            let mut response = command.into_response();
            response.append(&entry[..length])?;
            Ok(response)
        }
        Instruction::CachedPath(layer) => {
            signer
                .use_cache(layer, command.get_data())
                .ok_or(AppSW::BadCachePath)?;
            Ok(command.into_response())
        }
        Instruction::LeafPage(page) => {
            let mut response = command.into_response();
            response.append(signer.public_leaf_page(page).ok_or(AppSW::BadCachePath)?)?;
            Ok(response)
        }
    }
}

fn iteration(data: &[u8]) -> Result<u32, AppSW> {
    let data = data.try_into().map_err(|_| AppSW::WrongApduLength)?;
    Ok(u32::from_be_bytes(data))
}
