
(define-data-var security-manager principal tx-sender)
(define-data-var platform-active bool true)

(define-map transportation-systems
  { system-id: uint }
  {
    operator-principal: principal,
    system-name: (string-ascii 50),
    data-types: (string-ascii 60),
    last-assessment-date: uint,
    risk-level: (string-ascii 15)
  }
)

(define-map vulnerability-assessments
  { assessment-id: uint }
  {
    system-id: uint,
    vulnerability-count: uint,
    severity-score: uint,
    assessment-date: uint,
    remediation-status: (string-ascii 20)
  }
)

(define-map protection-measures
  { measure-id: uint }
  {
    system-id: uint,
    measure-type: (string-ascii 40),
    implementation-status: (string-ascii 15),
    cost: uint,
    completion-date: uint
  }
)

(define-map incident-logs
  { incident-id: uint }
  {
    system-id: uint,
    incident-type: (string-ascii 30),
    severity: uint,
    reported-date: uint,
    resolved: bool,
    response-time-minutes: uint
  }
)

(define-map compliance-records
  { record-id: uint }
  {
    system-id: uint,
    compliance-standard: (string-ascii 40),
    audit-date: uint,
    compliant: bool,
    violations: uint
  }
)

(define-data-var next-system-id uint u1)
(define-data-var next-assessment-id uint u1)
(define-data-var next-measure-id uint u1)
(define-data-var next-incident-id uint u1)
(define-data-var next-record-id uint u1)

(define-constant ERR-NOT-MANAGER (err u100))
(define-constant ERR-PLATFORM-INACTIVE (err u101))
(define-constant ERR-SYSTEM-NOT-FOUND (err u102))
(define-constant ERR-INVALID-SEVERITY (err u103))

(define-public (register-system (system-name (string-ascii 50)) (data-types (string-ascii 60)))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (map-set transportation-systems
      { system-id: (var-get next-system-id) }
      {
        operator-principal: tx-sender,
        system-name: system-name,
        data-types: data-types,
        last-assessment-date: u0,
        risk-level: "unknown"
      }
    )
    (var-set next-system-id (+ (var-get next-system-id) u1))
    (ok (var-get next-system-id))
  )
)

(define-public (submit-vulnerability-assessment (system-id uint) (vulnerability-count uint) (severity-score uint))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (asserts! (is-some (map-get? transportation-systems { system-id: system-id })) ERR-SYSTEM-NOT-FOUND)
    (asserts! (<= severity-score u100) ERR-INVALID-SEVERITY)
    (let ((risk-level (if (>= severity-score u75) "critical" (if (>= severity-score u50) "high" (if (>= severity-score u25) "medium" "low")))))
      (map-set vulnerability-assessments
        { assessment-id: (var-get next-assessment-id) }
        {
          system-id: system-id,
          vulnerability-count: vulnerability-count,
          severity-score: severity-score,
          assessment-date: burn-block-height,
          remediation-status: "pending"
        }
      )
      (let ((sys (unwrap! (map-get? transportation-systems { system-id: system-id }) ERR-SYSTEM-NOT-FOUND)))
        (map-set transportation-systems
          { system-id: system-id }
          {
            operator-principal: (get operator-principal sys),
            system-name: (get system-name sys),
            data-types: (get data-types sys),
            last-assessment-date: burn-block-height,
            risk-level: risk-level
          }
        )
      )
      (var-set next-assessment-id (+ (var-get next-assessment-id) u1))
      (ok (var-get next-assessment-id))
    )
  )
)

(define-public (implement-protection (system-id uint) (measure-type (string-ascii 40)) (cost uint))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (asserts! (is-some (map-get? transportation-systems { system-id: system-id })) ERR-SYSTEM-NOT-FOUND)
    (map-set protection-measures
      { measure-id: (var-get next-measure-id) }
      {
        system-id: system-id,
        measure-type: measure-type,
        implementation-status: "in-progress",
        cost: cost,
        completion-date: u0
      }
    )
    (var-set next-measure-id (+ (var-get next-measure-id) u1))
    (ok (var-get next-measure-id))
  )
)

(define-public (complete-protection (measure-id uint))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (let ((measure (unwrap! (map-get? protection-measures { measure-id: measure-id }) (err u104))))
      (map-set protection-measures
        { measure-id: measure-id }
        {
          system-id: (get system-id measure),
          measure-type: (get measure-type measure),
          implementation-status: "completed",
          cost: (get cost measure),
          completion-date: burn-block-height
        }
      )
      (ok true)
    )
  )
)

(define-public (log-incident (system-id uint) (incident-type (string-ascii 30)) (severity uint))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (asserts! (is-some (map-get? transportation-systems { system-id: system-id })) ERR-SYSTEM-NOT-FOUND)
    (asserts! (<= severity u10) ERR-INVALID-SEVERITY)
    (map-set incident-logs
      { incident-id: (var-get next-incident-id) }
      {
        system-id: system-id,
        incident-type: incident-type,
        severity: severity,
        reported-date: burn-block-height,
        resolved: false,
        response-time-minutes: u0
      }
    )
    (var-set next-incident-id (+ (var-get next-incident-id) u1))
    (ok (var-get next-incident-id))
  )
)

(define-public (resolve-incident (incident-id uint) (response-time uint))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (let ((incident (unwrap! (map-get? incident-logs { incident-id: incident-id }) (err u105))))
      (map-set incident-logs
        { incident-id: incident-id }
        {
          system-id: (get system-id incident),
          incident-type: (get incident-type incident),
          severity: (get severity incident),
          reported-date: (get reported-date incident),
          resolved: true,
          response-time-minutes: response-time
        }
      )
      (ok true)
    )
  )
)

(define-public (record-compliance (system-id uint) (compliance-standard (string-ascii 40)) (compliant bool) (violations uint))
  (begin
    (asserts! (is-eq (var-get platform-active) true) ERR-PLATFORM-INACTIVE)
    (asserts! (is-some (map-get? transportation-systems { system-id: system-id })) ERR-SYSTEM-NOT-FOUND)
    (map-set compliance-records
      { record-id: (var-get next-record-id) }
      {
        system-id: system-id,
        compliance-standard: compliance-standard,
        audit-date: burn-block-height,
        compliant: compliant,
        violations: violations
      }
    )
    (var-set next-record-id (+ (var-get next-record-id) u1))
    (ok (var-get next-record-id))
  )
)

(define-read-only (get-system-info (system-id uint))
  (map-get? transportation-systems { system-id: system-id })
)

(define-read-only (get-vulnerability-assessment (assessment-id uint))
  (map-get? vulnerability-assessments { assessment-id: assessment-id })
)

(define-read-only (get-protection-measure (measure-id uint))
  (map-get? protection-measures { measure-id: measure-id })
)

(define-read-only (get-incident (incident-id uint))
  (map-get? incident-logs { incident-id: incident-id })
)

(define-read-only (get-compliance-record (record-id uint))
  (map-get? compliance-records { record-id: record-id })
)

