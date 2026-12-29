//! Pure-Rust zero-dependency PDF 1.4 incident report exporter (`export --format pdf`).
//!
//! Renders a paginated forensic summary report with latency statistics, vector
//! latency waterfall bars, protocol/provider tallies, and a redacted exchange
//! table across both commercial and clean-room public builds.
//!
//! Privacy contract: query strings, URL fragments, URL userinfo, raw request
//! and response headers, and raw bodies are never emitted into PDF content.

use std::collections::BTreeMap;

use super::PairedExchange;
use super::mermaid::{SequenceRow, collect_sequence_rows};
use crate::inspect::FilterExpr;
use crate::provider_streams::StreamSummary;

/// Maximum exchanges included in one PDF incident report.
const MAX_PDF_EXCHANGES: usize = 250;
/// Maximum bars drawn in the latency waterfall chart.
const MAX_WATERFALL_BARS: usize = 16;
/// Rows drawn on page 1 after summary and waterfall chart.
const FIRST_PAGE_ROWS: usize = 14;
/// Rows drawn on continuation pages.
const NEXT_PAGE_ROWS: usize = 42;
/// US Letter page dimensions in PDF points (1/72 inch).
const PAGE_WIDTH_PT: f32 = 612.0;
const PAGE_HEIGHT_PT: f32 = 792.0;
const MARGIN_X: f32 = 42.0;

fn append_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    if std::fmt::Write::write_fmt(buf, args).is_err() {
        buf.push_str("<fmt-error>");
    }
}

fn append_bytes_fmt(buf: &mut Vec<u8>, args: std::fmt::Arguments<'_>) {
    if std::io::Write::write_fmt(buf, args).is_err() {
        buf.extend_from_slice(b"% fmt-error\n");
    }
}

/// Escape ASCII text for a PDF literal string `(...)`, replacing control or
/// non-ASCII bytes with safe ASCII placeholders so Type1 Helvetica/Courier
/// streams stay valid across every PDF reader.
fn pdf_escape(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for ch in raw.chars().take(max_chars) {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if (0x20..=0x7e).contains(&(c as u32)) => out.push(c),
            '\t' | '\n' | '\r' => out.push(' '),
            _ => out.push('?'),
        }
    }
    out
}

#[derive(Clone, Debug)]
struct WaterfallBar {
    label: String,
    ms: f64,
    fraction: f32,
    is_error: bool,
}

fn solve_waterfall_bars(rows: &[SequenceRow]) -> Vec<WaterfallBar> {
    let timed: Vec<&SequenceRow> = rows
        .iter()
        .filter(|r| r.latency_ms.is_some())
        .take(MAX_WATERFALL_BARS)
        .collect();
    if timed.is_empty() {
        return Vec::new();
    }

    let max_ms = timed
        .iter()
        .filter_map(|r| r.latency_ms)
        .fold(1.0_f64, f64::max);
    let mut bars = Vec::with_capacity(timed.len());
    for row in timed {
        let ms = row.latency_ms.unwrap_or(0.0);
        let frac = ((ms / max_ms) as f32).clamp(0.03, 1.0);
        bars.push(WaterfallBar {
            label: format!("#{} {}", row.id, row.request_label),
            ms,
            fraction: frac,
            is_error: row.is_error,
        });
    }
    bars
}

fn percentile_ms(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Render a valid multi-page PDF 1.4 forensic report for captured exchanges.
pub(super) fn render_pdf(
    exchanges: &[PairedExchange],
    streams_by_session: &BTreeMap<(usize, u64), StreamSummary>,
    filter: Option<&FilterExpr>,
) -> Result<Vec<u8>, String> {
    let (participants, rows) =
        collect_sequence_rows(exchanges, streams_by_session, filter, MAX_PDF_EXCHANGES);

    let total_exchanges = rows.len();
    let error_count = rows.iter().filter(|r| r.is_error).count();
    let mut latencies: Vec<f64> = rows.iter().filter_map(|r| r.latency_ms).collect();
    latencies.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile_ms(&latencies, 0.50);
    let p95 = percentile_ms(&latencies, 0.95);
    let max_ms = latencies.last().copied().unwrap_or(0.0);

    let mut llm_in: u64 = 0;
    let mut llm_out: u64 = 0;
    let mut llm_streams: usize = 0;
    for row in &rows {
        if let Some(summary) = streams_by_session.get(&(row.session_idx, row.id)) {
            llm_streams += 1;
            llm_in = llm_in.saturating_add(summary.usage.input_tokens.unwrap_or(0));
            llm_out = llm_out.saturating_add(summary.usage.output_tokens.unwrap_or(0));
        }
    }

    let bars = solve_waterfall_bars(&rows);
    let mut page_streams: Vec<String> = Vec::with_capacity(1 + rows.len() / NEXT_PAGE_ROWS);

    // Page 1: header, summary box, latency waterfall chart, first table slice.
    let mut p1 = String::with_capacity(4096);
    // Warm Flexoki paper header banner.
    p1.push_str("0.949 0.941 0.898 rg 42 714 528 46 re f\n");
    p1.push_str("0.125 0.369 0.651 rg 42 714 528 2 re f\n");
    p1.push_str("0.063 0.059 0.059 rg\n");
    p1.push_str("BT /F2 15 Tf 54 740 Td (Genesis Wiretap - Protocol Incident Report) Tj ET\n");
    append_fmt(
        &mut p1,
        format_args!(
            "BT /F1 9 Tf 54 724 Td (Redacted forensic summary | v{} | secrets, headers, queries, and raw bodies excluded) Tj ET\n",
            pdf_escape(env!("CARGO_PKG_VERSION"), 32)
        ),
    );

    // Summary metrics block.
    let summary_line1 = format!(
        "Exchanges: {total_exchanges}   Errors/Divergences: {error_count}   Endpoints: {}   LLM streams: {llm_streams}",
        participants.len()
    );
    let summary_line2 = format!(
        "Latency (ms): p50={p50:.1}   p95={p95:.1}   max={max_ms:.1}   LLM tokens: in={llm_in} out={llm_out}"
    );
    p1.push_str("0.341 0.337 0.325 rg\n");
    append_fmt(
        &mut p1,
        format_args!(
            "BT /F3 9 Tf 42 694 Td ({}) Tj ET\n",
            pdf_escape(&summary_line1, 96)
        ),
    );
    append_fmt(
        &mut p1,
        format_args!(
            "BT /F3 9 Tf 42 680 Td ({}) Tj ET\n",
            pdf_escape(&summary_line2, 96)
        ),
    );

    // Vector latency waterfall bars.
    let mut y = 656.0_f32;
    p1.push_str("0.063 0.059 0.059 rg\n");
    p1.push_str("BT /F2 11 Tf 42 660 Td (Latency Waterfall) Tj ET\n");
    y -= 14.0;
    if bars.is_empty() {
        p1.push_str("0.341 0.337 0.325 rg\n");
        p1.push_str(
            "BT /F1 9 Tf 42 642 Td (No timed responses matched the active filter.) Tj ET\n",
        );
        y = 626.0;
    } else {
        let bar_x = 244.0_f32;
        let bar_max_w = 266.0_f32;
        for bar in &bars {
            let bar_w = (bar.fraction * bar_max_w).max(3.0);
            p1.push_str("0.063 0.059 0.059 rg\n");
            append_fmt(
                &mut p1,
                format_args!(
                    "BT /F3 8 Tf {MARGIN_X:.1} {y:.1} Td ({}) Tj ET\n",
                    pdf_escape(&bar.label, 38)
                ),
            );
            if bar.is_error {
                p1.push_str("0.686 0.188 0.161 rg ");
            } else {
                p1.push_str("0.125 0.369 0.651 rg ");
            }
            append_fmt(
                &mut p1,
                format_args!("{bar_x:.1} {:.1} {bar_w:.1} 8.0 re f\n", y - 1.5),
            );
            p1.push_str("0.341 0.337 0.325 rg\n");
            let ms_label = format_bounded_ms(bar.ms);
            append_fmt(
                &mut p1,
                format_args!("BT /F3 8 Tf 516.0 {y:.1} Td ({ms_label}) Tj ET\n"),
            );
            y -= 12.5;
        }
        y -= 10.0;
    }

    // Exchange table header + first page rows.
    draw_table_header(&mut p1, y);
    y -= 15.0;
    let mut first_written = 0usize;
    if rows.is_empty() {
        p1.push_str("0.341 0.337 0.325 rg\n");
        append_fmt(
            &mut p1,
            format_args!("BT /F1 9 Tf 1 0 0 1 42.0 {y:.1} Tm (No matching exchanges.) Tj ET\n"),
        );
    } else {
        for row in rows.iter().take(FIRST_PAGE_ROWS) {
            if y < 56.0 {
                break;
            }
            draw_table_row(&mut p1, y, row);
            y -= 14.0;
            first_written += 1;
        }
    }
    page_streams.push(p1);

    // Continuation pages if more rows remain.
    let mut offset = first_written;
    while offset < rows.len() {
        let end = (offset + NEXT_PAGE_ROWS).min(rows.len());
        let mut pg = String::with_capacity(2048);
        let page_num = page_streams.len() + 1;
        pg.push_str("0.341 0.337 0.325 rg\n");
        append_fmt(
            &mut pg,
            format_args!(
                "BT /F1 9 Tf 42 752 Td (Genesis Wiretap Incident Report - Page {page_num}) Tj ET\n"
            ),
        );
        let mut py = 732.0_f32;
        draw_table_header(&mut pg, py);
        py -= 15.0;
        for row in &rows[offset..end] {
            draw_table_row(&mut pg, py, row);
            py -= 14.0;
        }
        page_streams.push(pg);
        offset = end;
    }

    Ok(assemble_pdf_document(&page_streams))
}

fn format_bounded_ms(ms: f64) -> String {
    if !ms.is_finite() || ms < 0.0 {
        return "0.0 ms".to_string();
    }
    if ms >= 1_000_000.0 {
        return ">999999 ms".to_string();
    }
    format!("{ms:.1} ms")
}

fn draw_table_header(stream: &mut String, y: f32) {
    stream.push_str("0.949 0.941 0.898 rg ");
    append_fmt(
        stream,
        format_args!("{MARGIN_X:.1} {:.1} 528.0 14.0 re f\n", y - 3.5),
    );
    stream.push_str("0.063 0.059 0.059 rg\n");
    append_fmt(
        stream,
        format_args!(
            "BT /F2 8.5 Tf 1 0 0 1 46.0 {y:.1} Tm (ID) Tj 1 0 0 1 86.0 {y:.1} Tm (Endpoint) Tj 1 0 0 1 200.0 {y:.1} Tm (Request) Tj 1 0 0 1 418.0 {y:.1} Tm (Response) Tj ET\n"
        ),
    );
}

fn draw_table_row(stream: &mut String, y: f32, row: &SequenceRow) {
    let id_str = pdf_escape(&format!("#{}", row.id), 7);
    let peer = pdf_escape(&row.peer_label, 21);
    let req = pdf_escape(&row.request_label, 40);
    let resp = pdf_escape(row.response_label.as_deref().unwrap_or("pending"), 28);
    if row.is_error {
        stream.push_str("0.686 0.188 0.161 rg\n");
    } else {
        stream.push_str("0.063 0.059 0.059 rg\n");
    }
    append_fmt(
        stream,
        format_args!(
            "BT /F3 8 Tf 1 0 0 1 46.0 {y:.1} Tm ({id_str}) Tj 1 0 0 1 86.0 {y:.1} Tm ({peer}) Tj 1 0 0 1 200.0 {y:.1} Tm ({req}) Tj 1 0 0 1 418.0 {y:.1} Tm ({resp}) Tj ET\n"
        ),
    );
}

/// Assemble a structurally valid PDF 1.4 byte stream with exact `xref` offsets.
///
/// Object layout:
/// - `1 0 obj`: Catalog
/// - `2 0 obj`: Pages
/// - `3 0 obj`: Helvetica (`/F1`)
/// - `4 0 obj`: Helvetica-Bold (`/F2`)
/// - `5 0 obj`: Courier (`/F3`)
/// - `6 0 obj`: Document Info dictionary
/// - `7 + 2*i`: Page object `i`
/// - `8 + 2*i`: Content stream `i`
fn assemble_pdf_document(page_streams: &[String]) -> Vec<u8> {
    let page_count = page_streams.len();
    let total_objects = 6 + page_count * 2;
    let mut out: Vec<u8> = Vec::with_capacity(4096 + page_count * 2048);
    let mut offsets: Vec<usize> = Vec::with_capacity(total_objects + 1);
    offsets.push(0); // Object 0 is the free head entry.

    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    // 1: Catalog
    offsets.push(out.len());
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    // 2: Pages
    let mut kids = String::with_capacity(page_count * 10);
    for i in 0..page_count {
        let page_obj = 7 + i * 2;
        if i > 0 {
            kids.push(' ');
        }
        append_fmt(&mut kids, format_args!("{page_obj} 0 R"));
    }
    offsets.push(out.len());
    out.extend_from_slice(
        format!("2 0 obj\n<< /Type /Pages /Count {page_count} /Kids [{kids}] >>\nendobj\n")
            .as_bytes(),
    );

    // 3..5: Standard PDF Type1 fonts (zero embedded font licensing issues).
    offsets.push(out.len());
    out.extend_from_slice(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    );
    offsets.push(out.len());
    out.extend_from_slice(
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    );
    offsets.push(out.len());
    out.extend_from_slice(
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
    );

    // 6: Info dictionary
    offsets.push(out.len());
    out.extend_from_slice(
        format!(
            "6 0 obj\n<< /Title (Genesis Wiretap Incident Report) /Creator (Genesis Wiretap {}) /Producer (Genesis Wiretap PDF 1.4) >>\nendobj\n",
            pdf_escape(env!("CARGO_PKG_VERSION"), 32)
        )
        .as_bytes(),
    );

    // Pages + content streams
    for (i, content) in page_streams.iter().enumerate() {
        let page_obj = 7 + i * 2;
        let stream_obj = page_obj + 1;
        offsets.push(out.len());
        out.extend_from_slice(
            format!(
                "{page_obj} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH_PT:.0} {PAGE_HEIGHT_PT:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {stream_obj} 0 R >>\nendobj\n"
            )
            .as_bytes(),
        );
        let bytes = content.as_bytes();
        offsets.push(out.len());
        out.extend_from_slice(
            format!(
                "{stream_obj} 0 obj\n<< /Length {} >>\nstream\n",
                bytes.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"endstream\nendobj\n");
    }

    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", total_objects + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets[1..] {
        append_bytes_fmt(&mut out, format_args!("{offset:010} 00000 n \n"));
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            total_objects + 1
        )
        .as_bytes(),
    );
    out
}
