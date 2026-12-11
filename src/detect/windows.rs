//! Windows 보안 이벤트 로그 폴링 (EvtQuery). SYSTEM 또는 관리자 권한이 필요하다.

use super::{emit, winevent, Tx};
use crate::daemon::sleep_unless;
use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows::core::HSTRING;
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE,
};

const BASE_FILTER: &str = "(EventID=4624 or EventID=4625)";
const POLL: Duration = Duration::from_secs(2);

pub fn run(tx: Tx, stop: Arc<AtomicBool>) -> Result<()> {
    let mut last =
        latest_record_id().context("보안 이벤트 로그를 읽을 수 없습니다 (관리자 권한 필요)")?;
    log_info!("Windows 보안 로그 감시 시작 (기준 레코드 {last})");

    while !stop.load(Ordering::Relaxed) {
        let query = format!("*[System[{BASE_FILTER} and EventRecordID>{last}]]");
        let events = query_xml(&query, false, 500)?;
        if events.is_empty() {
            // 로그가 지워지면 레코드 번호가 처음부터 다시 시작한다.
            let latest = latest_record_id()?;
            if latest < last {
                log_warn!("보안 로그가 초기화되었습니다 ({last} -> {latest})");
                last = latest;
            }
        }
        for xml in events {
            if let Some(id) = winevent::record_id(&xml) {
                last = last.max(id);
            }
            if let Some(ev) = winevent::parse(&xml) {
                emit(&tx, ev)?;
            }
        }
        sleep_unless(&stop, POLL);
    }
    Ok(())
}

fn latest_record_id() -> Result<u64> {
    let query = format!("*[System[{BASE_FILTER}]]");
    Ok(query_xml(&query, true, 1)?
        .first()
        .and_then(|x| winevent::record_id(x))
        .unwrap_or(0))
}

struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

fn query_xml(query: &str, newest_first: bool, max: usize) -> Result<Vec<String>> {
    let direction = if newest_first {
        EvtQueryReverseDirection.0
    } else {
        EvtQueryForwardDirection.0
    };
    let results = unsafe {
        EvtQuery(
            EVT_HANDLE::default(),
            &HSTRING::from("Security"),
            &HSTRING::from(query),
            EvtQueryChannelPath.0 | direction,
        )
    }
    .context("EvtQuery 실패")?;
    let results = Handle(results);

    let mut out = Vec::new();
    while out.len() < max {
        let mut handles = [0isize; 32];
        let mut returned = 0u32;
        // 더 이상 이벤트가 없으면 ERROR_NO_MORE_ITEMS 로 실패한다.
        if unsafe { EvtNext(results.0, &mut handles, 0, 0, &mut returned) }.is_err() {
            break;
        }
        for raw in &handles[..returned as usize] {
            let event = Handle(EVT_HANDLE(*raw));
            if out.len() < max {
                out.push(render_xml(event.0)?);
            }
        }
    }
    Ok(out)
}

fn render_xml(event: EVT_HANDLE) -> Result<String> {
    let mut used = 0u32;
    let mut count = 0u32;
    unsafe {
        // 첫 호출은 필요한 버퍼 크기를 알아내기 위한 것 (ERROR_INSUFFICIENT_BUFFER).
        let _ = EvtRender(
            EVT_HANDLE::default(),
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut count,
        );
        let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
        EvtRender(
            EVT_HANDLE::default(),
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut count,
        )
        .context("EvtRender 실패")?;
        let len = (used as usize / 2).min(buf.len());
        Ok(String::from_utf16_lossy(&buf[..len])
            .trim_end_matches('\0')
            .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 실제 보안 로그 읽기 확인 (관리자 권한 필요): cargo test -- --ignored --nocapture
    #[test]
    #[ignore]
    fn reads_recent_security_events() {
        let latest = latest_record_id().expect("보안 로그 읽기");
        let events = query_xml(&format!("*[System[{BASE_FILTER}]]"), true, 50).unwrap();
        println!("latest record = {latest}, fetched = {}", events.len());
        assert!(events.iter().all(|x| winevent::record_id(x).is_some()));
        for xml in &events {
            if let Some(ev) = winevent::parse(xml) {
                println!("{ev:?}");
            }
        }
    }
}
