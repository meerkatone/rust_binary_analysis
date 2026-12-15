mod atomic_output;
use binaryninja::background_task::BackgroundTask;
use binaryninja::binary_view::{BinaryView, BinaryViewBase, StringType};
use binaryninja::command::register_command;
use binaryninja::function::Function;
use binaryninja::interaction;
use binaryninja::logger::{BnLogLevel, Logger};
use binaryninja::rc::Ref;
use binaryninja::Endianness;

use arrow::array::{Float64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

static SCAN_RUNNING: AtomicBool = AtomicBool::new(false);

struct ScanGuard;

impl ScanGuard {
    fn try_acquire() -> Option<Self> {
        SCAN_RUNNING
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ScanGuard {
    fn drop(&mut self) {
        SCAN_RUNNING.store(false, Ordering::Release);
    }
}

const DANGEROUS_FUNCTIONS: &[&str] = &[
    "system",
    "execve",
    "execle",
    "execvp",
    "execlp",
    "doSystemCmd",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SegmentInfo {
    start: u64,
    end: u64,
    readable: bool,
    writable: bool,
    executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct XrefInfo {
    function_name: String,
    function_start: String,
    xref_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BinaryAnalysisResult {
    binary: String,
    file_hash: String,
    architecture: String,
    endianness: String,
    average_cyclomatic_complexity: f64,
    entropy: f64,
    functions: Vec<(String, String)>,
    strings: Vec<(String, String)>,
    segments: Vec<SegmentInfo>,
    xrefs_to_system: Vec<XrefInfo>,
}

fn get_file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string())
}

fn get_architecture(bv: &BinaryView) -> String {
    bv.default_arch()
        .map(|arch| arch.name().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn get_endianness(bv: &BinaryView) -> String {
    match bv.default_endianness() {
        Endianness::LittleEndian => "Little".to_string(),
        Endianness::BigEndian => "Big".to_string(),
    }
}

#[cfg(test)]
fn get_hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn cyclomatic_complexity_for_graph(nodes: usize, edges: &[(usize, usize)]) -> u32 {
    if nodes == 0 {
        return 1;
    }

    let mut parent: Vec<usize> = (0..nodes).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }

    let mut internal_edges: u64 = 0;
    for &(src, dst) in edges {
        if src < nodes && dst < nodes {
            internal_edges += 1;
            let ra = find(&mut parent, src);
            let rb = find(&mut parent, dst);
            if ra != rb {
                parent[ra] = rb;
            }
        }
    }

    let components = (0..nodes)
        .filter(|&idx| find(&mut parent, idx) == idx)
        .count() as u64;
    complexity_from_counts(internal_edges, nodes as u64, components.max(1))
}

fn calculate_cyclomatic_complexity(function: &Function) -> u32 {
    let basic_blocks = function.basic_blocks();
    let nodes = basic_blocks.len();
    if nodes == 0 {
        return 1;
    }

    let mut block_index: HashMap<(u64, u64), usize> = HashMap::with_capacity(nodes);
    for (idx, block) in basic_blocks.iter().enumerate() {
        block_index.insert((block.start(), block.end()), idx);
    }

    let mut graph_edges = Vec::with_capacity(nodes);
    for (idx, block) in basic_blocks.iter().enumerate() {
        for edge in &block.outgoing_edges() {
            if let Some(&target_idx) = block_index.get(&(edge.target.start(), edge.target.end())) {
                graph_edges.push((idx, target_idx));
            }
        }
    }

    cyclomatic_complexity_for_graph(nodes, &graph_edges)
}

fn complexity_from_counts(edges: u64, nodes: u64, components: u64) -> u32 {
    let complexity = (i128::from(edges) - i128::from(nodes) + 2 * i128::from(components))
        .clamp(1, i128::from(u32::MAX));
    complexity as u32
}

fn entropy_from_counts(byte_count: &[u64; 256]) -> f64 {
    let total: u64 = byte_count.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let data_length = total as f64;
    let mut entropy = 0.0;

    for &count in byte_count.iter().filter(|&&count| count != 0) {
        let probability = count as f64 / data_length;
        entropy -= probability * probability.log2();
    }

    entropy
}

/// Hash and count bytes in one bounded-memory pass, before loading a view.
fn file_statistics(reader: &mut impl Read) -> std::io::Result<(String, f64)> {
    let mut hasher = Sha256::new();
    let mut counts = [0u64; 256];
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let length = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(length) => length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&buffer[..length]);
        for &byte in &buffer[..length] {
            counts[usize::from(byte)] += 1;
        }
    }
    Ok((
        format!("{:x}", hasher.finalize()),
        entropy_from_counts(&counts),
    ))
}

#[cfg(test)]
fn compute_entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    entropy_from_counts(&counts)
}

fn decode_string_bytes(data: &[u8], ty: StringType, little_endian: bool) -> String {
    match ty {
        StringType::Utf16String => {
            let units = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&chunk| {
                    if little_endian {
                        u16::from_le_bytes(chunk)
                    } else {
                        u16::from_be_bytes(chunk)
                    }
                })
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>();
            String::from_utf16_lossy(&units)
        }
        StringType::Utf32String => data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&chunk| {
                if little_endian {
                    u32::from_le_bytes(chunk)
                } else {
                    u32::from_be_bytes(chunk)
                }
            })
            .take_while(|value| *value != 0)
            .map(|value| char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        _ => {
            let trimmed = match data.iter().position(|&b| b == 0) {
                Some(pos) => &data[..pos],
                None => data,
            };
            String::from_utf8_lossy(trimmed).into_owned()
        }
    }
}

fn decode_string(
    bv: &BinaryView,
    start: u64,
    length: usize,
    ty: StringType,
    little_endian: bool,
) -> String {
    let data = bv.read_vec(start, length);
    decode_string_bytes(&data, ty, little_endian)
}

fn get_segments(bv: &BinaryView) -> Vec<SegmentInfo> {
    bv.segments()
        .iter()
        .map(|segment| {
            let range = segment.address_range();
            SegmentInfo {
                start: range.start,
                end: range.end,
                readable: segment.readable(),
                writable: segment.writable(),
                executable: segment.executable(),
            }
        })
        .collect()
}

fn find_xrefs_to_dangerous_functions(bv: &BinaryView) -> Vec<XrefInfo> {
    let mut xref_info = Vec::new();

    for &func_name in DANGEROUS_FUNCTIONS {
        // Mach-O and 32-bit Windows symbols carry a leading underscore. An
        // import usually has several symbols under one name (the PLT or stub
        // function and the external symbol), and calls reference the stub, so
        // collect every match rather than one arbitrary symbol.
        let mut addresses = Vec::new();
        for name in [func_name.to_string(), format!("_{func_name}")] {
            for symbol in bv.symbols_by_name(name.as_str()).iter() {
                if !addresses.contains(&symbol.address()) {
                    addresses.push(symbol.address());
                }
            }
        }
        for address in addresses {
            let xrefs = bv.code_refs_to_addr(address);
            for xref in &xrefs {
                // Functions actually covering this xref address.
                let containing = bv.functions_containing(xref.address);

                if containing.is_empty() {
                    xref_info.push(XrefInfo {
                        function_name: func_name.to_string(),
                        function_start: "unknown".to_string(),
                        xref_address: format!("0x{:x}", xref.address),
                    });
                } else {
                    for function in containing.iter() {
                        xref_info.push(XrefInfo {
                            function_name: func_name.to_string(),
                            function_start: format!("0x{:x}", function.start()),
                            xref_address: format!("0x{:x}", xref.address),
                        });
                    }
                }
            }
        }
    }

    xref_info
}

/// RAII guard ensuring `FileMetadata::close` runs even if analysis unwinds.
struct ViewGuard(Ref<BinaryView>);

impl Drop for ViewGuard {
    fn drop(&mut self) {
        self.0.file().close();
    }
}

fn analyse_binary(path: &Path) -> Option<BinaryAnalysisResult> {
    // Hash and entropy describe the original input file, not Binary Ninja's
    // potentially sparse or synthesized virtual address space.
    let (file_hash, entropy) = file_statistics(&mut fs::File::open(path).ok()?).ok()?;
    let bv_guard = ViewGuard(binaryninja::load(path)?);
    let bv = &bv_guard.0;

    let functions = bv.functions();
    let mut complexity_sum: u128 = 0;
    let mut function_count: usize = 0;
    let mut function_info = Vec::with_capacity(functions.len());

    for function in &functions {
        complexity_sum += u128::from(calculate_cyclomatic_complexity(&function));
        function_count += 1;
        // Debug formatting escaped quotes, backslashes, and control
        // characters in the exported name.
        function_info.push((
            function
                .symbol()
                .short_name()
                .to_string_lossy()
                .into_owned(),
            format!("0x{:x}", function.start()),
        ));
    }

    let avg_cc = if function_count == 0 {
        0.0
    } else {
        complexity_sum as f64 / function_count as f64
    };

    let filename = get_file_name(path);
    let architecture = get_architecture(bv);
    let little_endian = matches!(bv.default_endianness(), Endianness::LittleEndian);
    let endianness = get_endianness(bv);

    let strings: Vec<(String, String)> = bv
        .strings()
        .iter()
        .map(|s| {
            (
                decode_string(bv, s.start, s.length, s.ty, little_endian),
                format!("0x{:x}", s.start),
            )
        })
        .collect();

    let segment_info = get_segments(bv);
    let xrefs = find_xrefs_to_dangerous_functions(bv);

    drop(bv_guard);

    Some(BinaryAnalysisResult {
        binary: filename,
        file_hash,
        architecture,
        endianness,
        average_cyclomatic_complexity: avg_cc,
        entropy,
        functions: function_info,
        strings,
        segments: segment_info,
        xrefs_to_system: xrefs,
    })
}

#[cfg(test)]
fn average_complexity(complexities: &[u32]) -> f64 {
    if complexities.is_empty() {
        return 0.0;
    }
    complexities
        .iter()
        .map(|&value| f64::from(value))
        .sum::<f64>()
        / complexities.len() as f64
}

/// Add a partial-run suffix so cancelled or failed scans keep the complete report.
fn partial_output_path(path: &Path, suffix: &str) -> PathBuf {
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "binary_analysis_results".to_string());
    let name = match path.extension() {
        Some(extension) => format!("{stem}.{suffix}.{}", extension.to_string_lossy()),
        None => format!("{stem}.{suffix}"),
    };
    path.with_file_name(name)
}

/// Files to analyse, in sorted order so report rows are stable across runs.
/// All reports this plugin writes into the directory are left out.
fn collect_inputs(directory: &Path, output_file: &Path) -> std::io::Result<Vec<PathBuf>> {
    let reports = [
        output_file.to_path_buf(),
        partial_output_path(output_file, "cancelled"),
        partial_output_path(output_file, "incomplete"),
    ];
    // Only treat regular report files (not symlinks pointing to real inputs) as
    // canonical report targets so a symlinked report cannot hide an input file.
    let resolved_reports = reports.each_ref().map(|path| {
        fs::symlink_metadata(path)
            .ok()
            .filter(|meta| meta.file_type().is_file())
            .and_then(|_| fs::canonicalize(path).ok())
    });
    let has_existing_report = resolved_reports.iter().any(Option::is_some);
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let hidden = path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
        if hidden || reports.contains(&path) || !path.is_file() {
            continue;
        }
        if has_existing_report
            && fs::canonicalize(&path).ok().is_some_and(|path| {
                resolved_reports
                    .iter()
                    .flatten()
                    .any(|report| report == &path)
            })
        {
            continue;
        }
        paths.push(path);
    }
    paths.sort();
    Ok(paths)
}

struct DirectoryOutcome {
    analysed: usize,
    failed: Vec<String>,
    cancelled: bool,
    report: PathBuf,
}

/// Analyse every input in `directory`. `on_file(index, total, path)` runs
/// before each file. Cancellation before a file or during the final load
/// routes the collected results to the `.cancelled` report.
fn analyse_directory(
    directory: &Path,
    output_file: &Path,
    on_file: &dyn Fn(usize, usize, &Path),
    is_cancelled: &dyn Fn() -> bool,
) -> Result<DirectoryOutcome, Box<dyn std::error::Error>> {
    analyse_directory_with_loader(
        directory,
        output_file,
        on_file,
        is_cancelled,
        &analyse_binary,
    )
}

fn results_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("Binary", DataType::Utf8, false),
        Field::new("File_Hash", DataType::Utf8, false),
        Field::new("Architecture", DataType::Utf8, false),
        Field::new("Endianness", DataType::Utf8, false),
        Field::new("Average_Cyclomatic_Complexity", DataType::Float64, false),
        Field::new("Entropy", DataType::Float64, false),
        Field::new("Functions", DataType::Utf8, false),
        Field::new("Strings", DataType::Utf8, false),
        Field::new("Segments", DataType::Utf8, false),
        Field::new("Xrefs_to_System", DataType::Utf8, false),
    ]))
}

fn record_batch_for_results(
    results: &[BinaryAnalysisResult],
    schema: &Arc<Schema>,
) -> Result<RecordBatch, Box<dyn std::error::Error>> {
    let len = results.len();
    let mut binary_names = Vec::with_capacity(len);
    let mut file_hashes = Vec::with_capacity(len);
    let mut architectures = Vec::with_capacity(len);
    let mut endiannesses = Vec::with_capacity(len);
    let mut avg_complexities = Vec::with_capacity(len);
    let mut entropies = Vec::with_capacity(len);
    let mut functions_json = Vec::with_capacity(len);
    let mut strings_json = Vec::with_capacity(len);
    let mut segments_json = Vec::with_capacity(len);
    let mut xrefs_json = Vec::with_capacity(len);

    for result in results {
        binary_names.push(result.binary.as_str());
        file_hashes.push(result.file_hash.as_str());
        architectures.push(result.architecture.as_str());
        endiannesses.push(result.endianness.as_str());
        avg_complexities.push(result.average_cyclomatic_complexity);
        entropies.push(result.entropy);
        functions_json.push(serde_json::to_string(&result.functions)?);
        strings_json.push(serde_json::to_string(&result.strings)?);
        segments_json.push(serde_json::to_string(&result.segments)?);
        xrefs_json.push(serde_json::to_string(&result.xrefs_to_system)?);
    }

    Ok(RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(StringArray::from(binary_names)),
            Arc::new(StringArray::from(file_hashes)),
            Arc::new(StringArray::from(architectures)),
            Arc::new(StringArray::from(endiannesses)),
            Arc::new(Float64Array::from(avg_complexities)),
            Arc::new(Float64Array::from(entropies)),
            Arc::new(StringArray::from(functions_json)),
            Arc::new(StringArray::from(strings_json)),
            Arc::new(StringArray::from(segments_json)),
            Arc::new(StringArray::from(xrefs_json)),
        ],
    )?)
}

fn parquet_writer_properties() -> WriterProperties {
    WriterProperties::builder()
        .set_compression(parquet::basic::Compression::SNAPPY)
        .build()
}

fn analyse_directory_with_loader(
    directory: &Path,
    output_file: &Path,
    on_file: &dyn Fn(usize, usize, &Path),
    is_cancelled: &dyn Fn() -> bool,
    load: &dyn Fn(&Path) -> Option<BinaryAnalysisResult>,
) -> Result<DirectoryOutcome, Box<dyn std::error::Error>> {
    let binary_paths = collect_inputs(directory, output_file)?;
    let schema = results_schema();
    // Stream one RecordBatch per binary into a buffered same-directory temporary
    // file so memory stays bounded while avoiding unbuffered per-page syscalls.
    let mut output = atomic_output::AtomicOutput::new(output_file)?;
    let mut buf_writer = BufWriter::new(output.file_mut());
    let mut writer = ArrowWriter::try_new(
        &mut buf_writer,
        schema.clone(),
        Some(parquet_writer_properties()),
    )?;

    let mut analysed = 0usize;
    let mut failed = Vec::new();
    for (index, path) in binary_paths.iter().enumerate() {
        if is_cancelled() {
            break;
        }
        on_file(index, binary_paths.len(), path);
        match load(path) {
            Some(result) => {
                let batch = record_batch_for_results(std::slice::from_ref(&result), &schema)?;
                writer.write(&batch)?;
                writer.flush()?;
                analysed += 1;
            }
            None => failed.push(get_file_name(path)),
        }
    }

    if analysed == 0 {
        let empty = record_batch_for_results(&[], &schema)?;
        writer.write(&empty)?;
    }

    let cancelled = is_cancelled();
    let report = if cancelled {
        partial_output_path(output_file, "cancelled")
    } else if !failed.is_empty() {
        partial_output_path(output_file, "incomplete")
    } else {
        output_file.to_path_buf()
    };

    writer.close()?;
    buf_writer.flush()?;
    drop(buf_writer);
    output.commit_to(&report)?;

    Ok(DirectoryOutcome {
        analysed,
        failed,
        cancelled,
        report,
    })
}

#[cfg(test)]
fn write_results_to_parquet(
    results: &[BinaryAnalysisResult],
    output_file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = results_schema();
    let mut output = atomic_output::AtomicOutput::new(output_file)?;
    let mut buf_writer = BufWriter::new(output.file_mut());
    let mut writer = ArrowWriter::try_new(
        &mut buf_writer,
        schema.clone(),
        Some(parquet_writer_properties()),
    )?;

    if results.is_empty() {
        let empty = record_batch_for_results(&[], &schema)?;
        writer.write(&empty)?;
    } else {
        for result in results {
            let batch = record_batch_for_results(std::slice::from_ref(result), &schema)?;
            writer.write(&batch)?;
        }
    }

    writer.close()?;
    buf_writer.flush()?;
    drop(buf_writer);
    output.commit_to(output_file)?;

    Ok(())
}

fn outcome_message(outcome: &DirectoryOutcome) -> String {
    let mut message = format!(
        "Analysed {} binaries.\nResults saved to {:?}",
        outcome.analysed, outcome.report
    );
    if outcome.cancelled {
        message.push_str("\nThe scan was cancelled; the previous complete report was kept.");
    }
    if !outcome.failed.is_empty() {
        if !outcome.cancelled {
            message.push_str("\nThe scan was incomplete; the previous complete report was kept.");
        }
        message.push_str(&format!(
            "\n{} file(s) could not be loaded: {}",
            outcome.failed.len(),
            outcome.failed.join(", ")
        ));
    }
    message
}

fn analyse_directory_callback(_bv: &BinaryView) {
    let Some(scan_guard) = ScanGuard::try_acquire() else {
        interaction::show_message_box(
            "Analysis Already Running",
            "A directory analysis is already in progress. Wait for it to finish or cancel it first.",
            binaryninjacore_sys::BNMessageBoxButtonSet::OKButtonSet,
            binaryninjacore_sys::BNMessageBoxIcon::WarningIcon,
        );
        return;
    };
    if let Some(directory) =
        interaction::get_directory_name_input("Select directory of binaries to analyse", "")
    {
        let directory_path = directory;
        let output_file = directory_path.join("binary_analysis_results.parquet");
        if let Err(err) = thread::Builder::new()
            .name("rust_binary_analysis".to_string())
            .spawn(move || {
                let _scan_guard = scan_guard;
                let logger = Logger::new("rust_binary_analysis");
                let task = BackgroundTask::new("Analysing binaries", true);
                let _guard = task.enter();
                let outcome = analyse_directory(
                    &directory_path,
                    &output_file,
                    &|index, total, path| {
                        let name = get_file_name(path);
                        let progress = format!("Analysing {}/{}: {}", index + 1, total, name);
                        task.set_progress_text(&progress);
                        logger.log(BnLogLevel::InfoLog, &progress);
                    },
                    &|| task.is_cancelled(),
                )
                .map(|outcome| {
                    let message = outcome_message(&outcome);
                    let partial = outcome.cancelled || !outcome.failed.is_empty();
                    logger.log(
                        if partial {
                            BnLogLevel::WarningLog
                        } else {
                            BnLogLevel::InfoLog
                        },
                        &message.replace('\n', " "),
                    );
                    (
                        if outcome.cancelled {
                            "Analysis Cancelled".to_string()
                        } else if !outcome.failed.is_empty() {
                            "Analysis Incomplete".to_string()
                        } else {
                            "Analysis Complete".to_string()
                        },
                        message,
                        if partial {
                            binaryninjacore_sys::BNMessageBoxIcon::WarningIcon
                        } else {
                            binaryninjacore_sys::BNMessageBoxIcon::InformationIcon
                        },
                    )
                })
                .unwrap_or_else(|error| {
                    let message = format!("Error during analysis: {}", error);
                    logger.log(BnLogLevel::ErrorLog, &message);
                    (
                        "Error".to_string(),
                        message,
                        binaryninjacore_sys::BNMessageBoxIcon::ErrorIcon,
                    )
                });
                binaryninja::main_thread::execute_on_main_thread(move || {
                    interaction::show_message_box(
                        &outcome.0,
                        &outcome.1,
                        binaryninjacore_sys::BNMessageBoxButtonSet::OKButtonSet,
                        outcome.2,
                    );
                });
            })
        {
            interaction::show_message_box(
                "Error",
                &format!("Failed to start analysis thread: {err}"),
                binaryninjacore_sys::BNMessageBoxButtonSet::OKButtonSet,
                binaryninjacore_sys::BNMessageBoxIcon::ErrorIcon,
            );
        }
    }
}

#[no_mangle]
pub extern "C" fn CorePluginInit() -> bool {
    register_command(
        "Binary Analysis Tool\\Analyse Directory",
        "Analyse binaries in a directory and save results to a parquet file",
        analyse_directory_callback,
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complexity_handles_acyclic_and_branching_graphs_without_underflow() {
        assert_eq!(complexity_from_counts(0, 1, 1), 1);
        assert_eq!(complexity_from_counts(1099, 1100, 1), 1);
        assert_eq!(complexity_from_counts(4, 4, 1), 2);
        assert_eq!(complexity_from_counts(0, 2, 2), 2);
        assert_eq!(complexity_from_counts(u64::MAX, 1, 1), u32::MAX);
    }

    #[test]
    fn scan_guard_prevents_concurrent_scans_and_resets_on_drop() {
        let first = ScanGuard::try_acquire();
        assert!(first.is_some());
        assert!(ScanGuard::try_acquire().is_none());
        drop(first);
        assert!(ScanGuard::try_acquire().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn report_symlink_to_input_does_not_exclude_input_binary() {
        let directory = std::env::temp_dir().join(format!(
            "rust_binary_analysis_{}_symlink_input",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let input = directory.join("alpha.bin");
        fs::write(&input, b"payload").unwrap();
        let output = directory.join("binary_analysis_results.parquet");
        std::os::unix::fs::symlink(&input, &output).unwrap();
        let inputs = collect_inputs(&directory, &output).unwrap();
        assert_eq!(inputs, vec![input]);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn entropy_matches_shannon_bounds() {
        assert_eq!(compute_entropy(&[]), 0.0);
        assert_eq!(compute_entropy(&[0x41; 64]), 0.0);
        assert!((compute_entropy(&[0, 1, 0, 1]) - 1.0).abs() < 1e-12);
        let every_byte: Vec<u8> = (0..=u8::MAX).collect();
        assert!((compute_entropy(&every_byte) - 8.0).abs() < 1e-12);
    }

    #[test]
    fn streaming_statistics_match_whole_file_hash_and_entropy() {
        for length in [0, 1, 65535, 65536, 65537, 200_000] {
            let data: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            let (hash, entropy) = file_statistics(&mut data.as_slice()).unwrap();
            assert_eq!(hash, get_hash(&data));
            assert_eq!(entropy, compute_entropy(&data));
        }
    }

    #[test]
    fn streaming_statistics_retry_interruptions_and_propagate_read_errors() {
        struct Reader(usize);
        impl Read for Reader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(std::io::ErrorKind::Interrupted.into()),
                    2 => {
                        buffer[0] = b'x';
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        assert_eq!(
            file_statistics(&mut Reader(0)).unwrap(),
            (get_hash(b"x"), 0.0)
        );
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
        assert_eq!(
            file_statistics(&mut Broken).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn inputs_are_sorted_and_skip_all_reports() {
        let directory = std::env::temp_dir().join(format!(
            "rust_binary_analysis_{}_inputs",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let output = directory.join("binary_analysis_results.parquet");
        let partial = partial_output_path(&output, "cancelled");
        assert_eq!(
            partial,
            directory.join("binary_analysis_results.cancelled.parquet")
        );
        assert_eq!(
            partial_output_path(Path::new("/out/report"), "cancelled"),
            Path::new("/out/report.cancelled")
        );
        for name in ["zeta.bin", "alpha.bin", ".hidden", "mid.so"] {
            fs::write(directory.join(name), b"x").unwrap();
        }
        fs::write(&output, b"x").unwrap();
        fs::write(&partial, b"x").unwrap();
        #[cfg(unix)]
        {
            // Also cover relative report aliases and symlinks to real inputs.
            std::os::unix::fs::symlink(partial.file_name().unwrap(), directory.join("report-link"))
                .unwrap();
            std::os::unix::fs::symlink("mid.so", directory.join("sample-link")).unwrap();
        }
        fs::write(partial_output_path(&output, "incomplete"), b"x").unwrap();
        fs::create_dir_all(directory.join("subdirectory")).unwrap();
        let inputs = collect_inputs(&directory, &output).unwrap();
        let names: Vec<_> = inputs.iter().map(|path| get_file_name(path)).collect();
        #[cfg(unix)]
        assert_eq!(names, ["alpha.bin", "mid.so", "sample-link", "zeta.bin"]);
        #[cfg(not(unix))]
        assert_eq!(names, ["alpha.bin", "mid.so", "zeta.bin"]);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn cancelled_scan_keeps_the_complete_report_and_lists_failures() {
        let directory = std::env::temp_dir().join(format!(
            "rust_binary_analysis_{}_cancelled",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let output = directory.join("binary_analysis_results.parquet");
        fs::write(&output, b"previous complete report").unwrap();
        fs::write(directory.join("sample.bin"), b"x").unwrap();
        // Cancel before the first file, so no Binary Ninja load is attempted.
        let outcome = analyse_directory(
            &directory,
            &output,
            &|_, _, _| {
                panic!("cancelled scan should never start loading input");
            },
            &|| true,
        )
        .unwrap();
        assert!(outcome.cancelled);
        assert_eq!(outcome.analysed, 0);
        assert_eq!(outcome.report, partial_output_path(&output, "cancelled"));
        assert_eq!(fs::read(&output).unwrap(), b"previous complete report");
        assert!(fs::metadata(&outcome.report).unwrap().len() > 0);
        let message = outcome_message(&DirectoryOutcome {
            analysed: 2,
            failed: vec!["broken.bin".to_string()],
            cancelled: true,
            report: outcome.report.clone(),
        });
        assert!(message.contains("Analysed 2 binaries"));
        assert!(message.contains("cancelled"));
        assert!(message.contains("1 file(s) could not be loaded: broken.bin"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn failed_scan_preserves_complete_report_and_excludes_partial_reports() {
        let directory =
            std::env::temp_dir().join(format!("analysis_failed_{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let output = directory.join("binary_analysis_results.parquet");
        fs::write(&output, b"complete report").unwrap();
        fs::write(directory.join("broken.bin"), b"broken").unwrap();
        let outcome =
            analyse_directory_with_loader(&directory, &output, &|_, _, _| {}, &|| false, &|_| None)
                .unwrap();
        assert!(!outcome.cancelled);
        assert_eq!(outcome.failed, ["broken.bin"]);
        assert_eq!(outcome.report, partial_output_path(&output, "incomplete"));
        assert!(outcome_message(&outcome).contains("previous complete report was kept"));
        assert_eq!(fs::read(&output).unwrap(), b"complete report");
        assert!(fs::metadata(&outcome.report).unwrap().len() > 0);
        assert_eq!(
            collect_inputs(&directory, &output).unwrap(),
            [directory.join("broken.bin")]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn cancellation_during_final_load_preserves_complete_report() {
        let directory =
            std::env::temp_dir().join(format!("analysis_final_cancel_{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let output = directory.join("binary_analysis_results.parquet");
        fs::write(&output, b"complete report").unwrap();
        fs::write(directory.join("sample.bin"), b"sample").unwrap();
        let cancelled = std::cell::Cell::new(false);
        let outcome = analyse_directory_with_loader(
            &directory,
            &output,
            &|_, _, _| {},
            &|| cancelled.get(),
            &|_| {
                cancelled.set(true);
                Some(sample_result())
            },
        )
        .unwrap();
        assert!(outcome.cancelled);
        assert_eq!(outcome.analysed, 1);
        assert_eq!(outcome.report, partial_output_path(&output, "cancelled"));
        assert_eq!(fs::read(&output).unwrap(), b"complete report");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn average_complexity_does_not_overflow_u32_total() {
        assert_eq!(average_complexity(&[]), 0.0);
        assert_eq!(average_complexity(&[1, 3]), 2.0);
        assert_eq!(
            average_complexity(&[u32::MAX, u32::MAX]),
            f64::from(u32::MAX)
        );
    }

    fn sample_result() -> BinaryAnalysisResult {
        BinaryAnalysisResult {
            binary: "sample.bin".to_string(),
            file_hash: get_hash(b"sample"),
            architecture: "test".to_string(),
            endianness: "Little".to_string(),
            average_cyclomatic_complexity: 1.0,
            entropy: compute_entropy(b"sample"),
            functions: vec![],
            strings: vec![],
            segments: vec![],
            xrefs_to_system: vec![],
        }
    }

    #[test]
    fn non_empty_parquet_export_has_consistent_column_lengths() {
        let result = sample_result();
        let output = std::env::temp_dir().join(format!(
            "rust_binary_analysis_{}_column_lengths.parquet",
            std::process::id()
        ));
        write_results_to_parquet(&[result], &output).unwrap();
        assert!(fs::metadata(&output).unwrap().len() > 0);
        fs::remove_file(output).unwrap();
    }

    #[test]
    fn directory_analysis_flushes_one_row_group_per_binary() {
        use parquet::file::reader::{FileReader, SerializedFileReader};

        let directory =
            std::env::temp_dir().join(format!("analysis_row_groups_{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let output = directory.join("binary_analysis_results.parquet");
        fs::write(directory.join("a.bin"), b"aaa").unwrap();
        fs::write(directory.join("b.bin"), b"bbb").unwrap();

        let outcome =
            analyse_directory_with_loader(&directory, &output, &|_, _, _| {}, &|| false, &|_| {
                Some(sample_result())
            })
            .unwrap();
        assert_eq!(outcome.analysed, 2);

        let reader = SerializedFileReader::new(fs::File::open(&output).unwrap()).unwrap();
        assert_eq!(reader.metadata().num_row_groups(), 2);
        assert_eq!(reader.metadata().file_metadata().num_rows(), 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn cyclomatic_complexity_ignores_out_of_graph_edges() {
        assert_eq!(cyclomatic_complexity_for_graph(2, &[(0, 1), (1, 99)]), 1);
        assert_eq!(
            cyclomatic_complexity_for_graph(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]),
            2
        );
    }

    #[test]
    fn decode_string_bytes_handles_utf8_utf16_utf32_and_nuls() {
        assert_eq!(
            decode_string_bytes(b"hello\0world", StringType::AsciiString, true),
            "hello"
        );
        assert_eq!(
            decode_string_bytes(b"A\0B\0\0\0C\0", StringType::Utf16String, true),
            "AB"
        );
        assert_eq!(
            decode_string_bytes(b"\0A\0B\0\0", StringType::Utf16String, false),
            "AB"
        );
        let mut utf32 = Vec::new();
        utf32.extend_from_slice(&('X' as u32).to_le_bytes());
        utf32.extend_from_slice(&0x110000u32.to_le_bytes());
        utf32.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_string_bytes(&utf32, StringType::Utf32String, true),
            "X\u{fffd}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn get_file_name_preserves_non_utf8_lossily() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(OsStr::from_bytes(b"/tmp/bad\xff.bin"));
        assert_eq!(get_file_name(path), "bad\u{fffd}.bin");
    }
}
