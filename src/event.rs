#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
}

/// OS 별 감지기가 만들어 내는 로그인 이벤트.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginEvent {
    pub outcome: Outcome,
    pub user: String,
    /// 로그인 방식 (예: "SSH (publickey)", "원격 데스크톱 (RDP)")
    pub method: String,
    /// 원격 출처 (IP, 호스트)
    pub source: Option<String>,
    /// 실패 사유 등 부가 정보
    pub detail: Option<String>,
}

impl LoginEvent {
    pub fn new(outcome: Outcome, user: &str, method: impl Into<String>) -> Self {
        Self {
            outcome,
            user: user.to_string(),
            method: method.into(),
            source: None,
            detail: None,
        }
    }

    pub fn with_source(mut self, source: Option<&str>) -> Self {
        self.source = source
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// 중복 알림 억제에 쓰는 키.
    /// 원격 출처가 있는 실패는 사용자 이름을 바꿔 가며 시도하는 무차별 대입을 묶기 위해 출처 기준으로 묶는다.
    pub fn key(&self) -> String {
        if let (Outcome::Failure, Some(source)) = (self.outcome, &self.source) {
            return format!("Failure|{}|{source}", self.method);
        }
        format!(
            "{:?}|{}|{}|{}",
            self.outcome,
            self.user.to_lowercase(),
            self.method,
            self.source.as_deref().unwrap_or("")
        )
    }
}
