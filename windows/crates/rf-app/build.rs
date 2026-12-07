//! 构建脚本：在链接阶段为 Windows 可执行文件注入图标与版本信息资源。
//!
//! 交叉编译环境没有 `windres` / `rc.exe`，也不使用 `winresource` 之类会调用外部程序的
//! 工具。这里用纯 Rust 直接生成一个最小的 COFF 目标文件：它的 `.rsrc` 节内含完整的
//! PE 资源目录树（RT_GROUP_ICON、RT_ICON、RT_VERSION），并对每个
//! `IMAGE_RESOURCE_DATA_ENTRY.OffsetToData` 生成 `IMAGE_REL_AMD64_ADDR32NB` 重定位，
//! 由链接器在最终布局时把它修正为 RVA。GNU ld 识别名为 `.rsrc` 的节并据此填写 PE
//! 资源数据目录。
//!
//! 仅在目标系统为 Windows 时生成并注入；在 macOS 上构建本 crate 的库 / 测试时完全跳过。

use std::env;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const LANG_EN_US: u32 = 1033;

/// 与 Cargo 工作区版本保持一致的文件版本号。
const VERSION: &str = "0.2.0";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon_path = manifest_dir.join("../../../Assets/Icons/AppIcon.png");
    println!("cargo:rerun-if-changed={}", icon_path.display());

    let png = fs::read(&icon_path).unwrap_or_else(|error| {
        panic!("读取应用图标失败（{}）：{error}", icon_path.display());
    });

    let icon_png = encode_icon_png(&png);
    let group_icon = build_group_icon(icon_png.len() as u32);

    let (machine, reloc_type) = target_machine();
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    // 三个可执行文件各自一份资源对象。本包（rf-app）的 bin 由 cargo 自动注入；
    // rf-daemon / rf-probe 的 bin 不属于本包，由 `scripts/build*.{sh,ps1}` 通过
    // `cargo rustc -C link-arg=<对象>` 注入，因此这里也把它们的对象一并生成到 OUT_DIR。
    let targets = [
        ("rf_app", "RouteFence 线路围栏", "RouteFence.exe"),
        ("rf_daemon", "RouteFence 围栏守护服务", "rf-daemon.exe"),
        ("rf_probe", "RouteFence 出口 IP 探针", "rf-probe.exe"),
    ];
    for (stem, description, original_filename) in targets {
        let version = build_version_info(description, original_filename);
        let object = build_coff_object(&icon_png, &group_icon, &version, machine, reloc_type);
        let out_path = out_dir.join(format!("{stem}_resources.o"));
        fs::write(&out_path, &object).unwrap_or_else(|error| {
            panic!("写入资源目标文件失败（{}）：{error}", out_path.display());
        });
        if stem == "rf_app" {
            // 只给本包的可执行文件注入资源（库与测试目标不链接 PE 资源对象）。
            println!("cargo:rustc-link-arg-bins={}", out_path.display());
        }
    }
}

/// 目标架构对应的 COFF Machine 与 `ADDR32NB` 重定位类型。
fn target_machine() -> (u16, u16) {
    match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => (0x8664, 0x0003), // IMAGE_FILE_MACHINE_AMD64 / IMAGE_REL_AMD64_ADDR32NB
        Ok("aarch64") => (0xAA64, 0x0007), // IMAGE_FILE_MACHINE_ARM64 / IMAGE_REL_ARM64_ADDR32NB
        Ok("x86") => (0x014C, 0x0007),     // IMAGE_FILE_MACHINE_I386 / IMAGE_REL_I386_DIR32NB
        other => panic!("不支持的 Windows 目标架构：{other:?}"),
    }
}

/// 把 PNG 解码并缩放为 256×256，再重新编码为 PNG，作为 RT_ICON 的图像数据。
///
/// Windows Vista 起支持以 PNG 压缩的 256×256 图标图像。256 尺寸在图标目录中宽度/高度
/// 记为 0。
fn encode_icon_png(source: &[u8]) -> Vec<u8> {
    let image = image::load_from_memory(source)
        .expect("解码应用图标失败")
        .resize_exact(256, 256, image::imageops::FilterType::Lanczos3);
    let mut buffer = Cursor::new(Vec::new());
    image
        .write_to(&mut buffer, image::ImageFormat::Png)
        .expect("重新编码图标为 PNG 失败");
    buffer.into_inner()
}

/// 构造 RT_GROUP_ICON 数据（单个 256×256、32 位 PNG 图标）。
fn build_group_icon(icon_bytes: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 14);
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = icon
    out.extend_from_slice(&1u16.to_le_bytes()); // count
    out.push(0); // width  = 0 表示 256
    out.push(0); // height = 0 表示 256
    out.push(0); // color count
    out.push(0); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bit count
    out.extend_from_slice(&icon_bytes.to_le_bytes()); // bytes in resource
    out.extend_from_slice(&1u16.to_le_bytes()); // icon id
    out
}

/// 构造一份最小的 VS_VERSIONINFO 资源。
fn build_version_info(description: &str, original_filename: &str) -> Vec<u8> {
    let fixed = fixed_file_info();

    let strings = vec![
        string_node("CompanyName", "RouteFence"),
        string_node("FileDescription", description),
        string_node("FileVersion", VERSION),
        string_node("OriginalFilename", original_filename),
        string_node("ProductName", "RouteFence"),
        string_node("ProductVersion", VERSION),
    ];
    let string_table = container_node("040904B0", strings);
    let string_file_info = container_node("StringFileInfo", vec![string_table]);

    let translation = make_node("Translation", 0, 4, &translation_value(), &[]);
    let var_file_info = container_node("VarFileInfo", vec![translation]);

    make_node("VS_VERSION_INFO", 0, 52, &fixed, &[string_file_info, var_file_info])
}

/// VS_FIXEDFILEINFO（52 字节）。
fn fixed_file_info() -> Vec<u8> {
    let fields: [u32; 13] = [
        0xFEEF_04BD, // dwSignature
        0x0001_0000, // dwStrucVersion
        0x0000_0002, // dwFileVersionMS (0.2)
        0x0000_0000, // dwFileVersionLS
        0x0000_0002, // dwProductVersionMS
        0x0000_0000, // dwProductVersionLS
        0x0000_003F, // dwFileFlagsMask
        0x0000_0000, // dwFileFlags
        0x0004_0004, // dwFileOS = VOS_NT_WINDOWS32
        0x0000_0001, // dwFileType = VFT_APP
        0x0000_0000, // dwFileSubtype
        0x0000_0000, // dwFileDateMS
        0x0000_0000, // dwFileDateLS
    ];
    let mut out = Vec::with_capacity(52);
    for field in fields {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out
}

fn translation_value() -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    out.extend_from_slice(&0x0409u16.to_le_bytes()); // 语言：英文（美国）
    out.extend_from_slice(&0x04B0u16.to_le_bytes()); // 代码页：1200 (Unicode)
    out
}

/// 文本值节点：`wValueLength` 为含结尾 NUL 的 UTF-16 码元数量。
fn string_node(key: &str, value: &str) -> Vec<u8> {
    let value_units = value.encode_utf16().count() as u16 + 1;
    make_node(key, 1, value_units, &utf16z(value), &[])
}

/// 容器节点：`wType=1`、`wValueLength=0`，无自身值，仅带子节点。
fn container_node(key: &str, children: Vec<Vec<u8>>) -> Vec<u8> {
    make_node(key, 1, 0, &[], &children)
}

/// 组装一个版本信息节点。`value_length` 按 Windows 约定给出（文本为码元数，二进制为字节数）。
fn make_node(
    key: &str,
    value_type: u16,
    value_length: u16,
    value: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&0u16.to_le_bytes()); // wLength 占位
    node.extend_from_slice(&value_length.to_le_bytes());
    node.extend_from_slice(&value_type.to_le_bytes());
    for unit in utf16z(key) {
        node.extend_from_slice(&unit.to_le_bytes());
    }
    pad4(&mut node);
    node.extend_from_slice(value);
    pad4(&mut node);
    for child in children {
        node.extend_from_slice(child);
    }
    let length = node.len() as u16;
    node[0..2].copy_from_slice(&length.to_le_bytes());
    node
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2 + 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn pad4(buffer: &mut Vec<u8>) {
    while !buffer.len().is_multiple_of(4) {
        buffer.push(0);
    }
}

/// 生成包含单个 `.rsrc` 节的 COFF 目标文件。
fn build_coff_object(
    icon: &[u8],
    group_icon: &[u8],
    version: &[u8],
    machine: u16,
    reloc_type: u16,
) -> Vec<u8> {
    let (resource_section, relocations) = build_resource_section(icon, group_icon, version);

    let section_offset = 60usize; // COFF 文件头(20) + 节头(40)
    let raw_size = resource_section.len();
    let reloc_offset = section_offset + raw_size;
    let reloc_bytes = relocations.len() * 10;
    let symbol_offset = reloc_offset + reloc_bytes;
    let string_table = 4u32; // 空的字符串表（仅长度字段）

    let mut out = Vec::new();

    // —— COFF 文件头（20 字节）——
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    out.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    out.extend_from_slice(&(symbol_offset as u32).to_le_bytes()); // PointerToSymbolTable
    out.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    out.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    out.extend_from_slice(&0x0004u16.to_le_bytes()); // Characteristics

    // —— 节头（40 字节）——
    out.extend_from_slice(b".rsrc\0\0\0");
    out.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    out.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    out.extend_from_slice(&(raw_size as u32).to_le_bytes()); // SizeOfRawData
    out.extend_from_slice(&(section_offset as u32).to_le_bytes()); // PointerToRawData
    out.extend_from_slice(&(reloc_offset as u32).to_le_bytes()); // PointerToRelocations
    out.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    out.extend_from_slice(&(relocations.len() as u16).to_le_bytes()); // NumberOfRelocations
    out.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    out.extend_from_slice(&0x4030_0040u32.to_le_bytes()); // Characteristics

    debug_assert_eq!(out.len(), section_offset);
    out.extend_from_slice(&resource_section);

    // —— 重定位表 ——
    for &offset in &relocations {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex（指向 .rsrc 节符号）
        out.extend_from_slice(&reloc_type.to_le_bytes());
    }

    // —— 符号表（一个 .rsrc 节符号）——
    out.extend_from_slice(b".rsrc\0\0\0");
    out.extend_from_slice(&0u32.to_le_bytes()); // Value
    out.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber
    out.extend_from_slice(&0u16.to_le_bytes()); // Type
    out.push(3); // StorageClass = IMAGE_SYM_CLASS_STATIC
    out.push(0); // NumberOfAuxSymbols

    // —— 字符串表（空）——
    out.extend_from_slice(&string_table.to_le_bytes());

    out
}

/// 生成 `.rsrc` 节内容与需要重定位的 `OffsetToData` 字段偏移。
///
/// 资源树形如：Root → Type → Name → Language → DataEntry → Blob。
fn build_resource_section(
    icon: &[u8],
    group_icon: &[u8],
    version: &[u8],
) -> (Vec<u8>, Vec<usize>) {
    const ROOT: usize = 0;
    let type_base = ROOT + 16 + 3 * 8; // 40
    let lang_base = type_base + 3 * (16 + 8); // 112
    let data_base = lang_base + 3 * (16 + 8); // 184
    let blob_base = data_base + 3 * 16; // 232

    let icon_offset = blob_base;
    let group_offset = align_up(icon_offset + icon.len(), 4);
    let version_offset = align_up(group_offset + group_icon.len(), 4);
    let total = align_up(version_offset + version.len(), 4);

    let mut section = vec![0u8; total];

    write_directory(&mut section, ROOT, 3);
    write_entry(&mut section, ROOT, 0, RT_ICON, type_base);
    write_entry(&mut section, ROOT, 1, RT_GROUP_ICON, type_base + 24);
    write_entry(&mut section, ROOT, 2, RT_VERSION, type_base + 48);

    // Type 目录：各含一个 id=1 的子项，指向 Language 目录。
    for (index, lang_dir) in [lang_base, lang_base + 24, lang_base + 48].into_iter().enumerate() {
        let type_dir = type_base + index * 24;
        write_directory(&mut section, type_dir, 1);
        write_entry(&mut section, type_dir, 0, 1, lang_dir);
    }

    // Language 目录：各含一个语言项，指向 DataEntry。
    for (index, data_entry) in [data_base, data_base + 16, data_base + 32].into_iter().enumerate() {
        let lang_dir = lang_base + index * 24;
        write_directory(&mut section, lang_dir, 1);
        write_entry(&mut section, lang_dir, 0, LANG_EN_US, data_entry);
    }

    let blobs = [
        (icon_offset, icon),
        (group_offset, group_icon),
        (version_offset, version),
    ];

    let mut relocations = Vec::with_capacity(3);
    for (index, (blob_offset, blob)) in blobs.iter().enumerate() {
        let data_entry = data_base + index * 16;
        write_data_entry(&mut section, data_entry, *blob_offset, blob.len() as u32);
        relocations.push(data_entry); // OffsetToData 字段位于 data entry 起始处
        section[*blob_offset..*blob_offset + blob.len()].copy_from_slice(blob);
    }

    (section, relocations)
}

fn write_directory(section: &mut [u8], offset: usize, id_entries: u16) {
    // Characteristics + TimeDateStamp + MajorVersion + MinorVersion + Named + Id
    section[offset..offset + 16].fill(0);
    section[offset + 14..offset + 16].copy_from_slice(&id_entries.to_le_bytes());
}

fn write_entry(section: &mut [u8], dir_offset: usize, index: usize, name: u32, target: usize) {
    let at = dir_offset + 16 + index * 8;
    section[at..at + 4].copy_from_slice(&name.to_le_bytes());
    section[at + 4..at + 8].copy_from_slice(&(0x8000_0000u32 | target as u32).to_le_bytes());
}

fn write_data_entry(section: &mut [u8], offset: usize, data_offset: usize, size: u32) {
    section[offset..offset + 4].copy_from_slice(&(data_offset as u32).to_le_bytes());
    section[offset + 4..offset + 8].copy_from_slice(&size.to_le_bytes());
    section[offset + 8..offset + 12].copy_from_slice(&0u32.to_le_bytes()); // CodePage
    section[offset + 12..offset + 16].copy_from_slice(&0u32.to_le_bytes()); // Reserved
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}
