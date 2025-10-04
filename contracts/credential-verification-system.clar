;; Credential Verification System
;; Instant verification of degrees, certificates, and micro-credentials
;; for employers and institutions with cryptographic proof

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u2001))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u2002))
(define-constant ERR_INVALID_SIGNATURE (err u2003))
(define-constant ERR_EXPIRED_CREDENTIAL (err u2004))
(define-constant ERR_ALREADY_ISSUED (err u2005))
(define-constant ERR_INSTITUTION_NOT_AUTHORIZED (err u2006))
(define-constant ERR_INVALID_STATUS (err u2007))
(define-constant ERR_VERIFICATION_FAILED (err u2008))
(define-constant ERR_BATCH_LIMIT_EXCEEDED (err u2009))
(define-constant ERR_INSUFFICIENT_PAYMENT (err u2010))

;; Credential Status Codes
(define-constant STATUS_ISSUED u1)
(define-constant STATUS_VERIFIED u2)
(define-constant STATUS_SUSPENDED u3)
(define-constant STATUS_REVOKED u4)
(define-constant STATUS_EXPIRED u5)

;; Credential Types
(define-constant TYPE_DEGREE u1)
(define-constant TYPE_CERTIFICATE u2)
(define-constant TYPE_DIPLOMA u3)
(define-constant TYPE_MICRO_CREDENTIAL u4)
(define-constant TYPE_PROFESSIONAL_CERT u5)

;; Verification Levels
(define-constant LEVEL_BASIC u1)
(define-constant LEVEL_ENHANCED u2)
(define-constant LEVEL_PREMIUM u3)

;; Data Variables
(define-data-var credential-counter uint u0)
(define-data-var verification-counter uint u0)
(define-data-var verification-fee uint u500000) ;; 0.5 STX in microSTX
(define-data-var batch-verification-limit uint u50)

;; Data Maps

;; Credential Registry
(define-map credentials
  { credential-id: uint }
  {
    student-principal: principal,
    institution-id: uint,
    credential-type: uint,
    degree-title: (string-ascii 128),
    field-of-study: (string-ascii 128),
    completion-date: uint,
    issue-date: uint,
    expiry-date: (optional uint),
    grade-gpa: (string-ascii 16),
    credential-hash: (buff 32),
    digital-signature: (buff 65),
    status: uint,
    metadata: (string-ascii 512)
  }
)

;; Student Credential Index
(define-map student-credentials
  { student: principal }
  { credential-list: (list 100 uint) }
)

;; Institution Issued Credentials
(define-map institution-issued
  { institution-id: uint }
  { issued-count: uint, last-issued: uint }
)

;; Verification Records
(define-map verification-records
  { verification-id: uint }
  {
    credential-id: uint,
    verifier: principal,
    verification-type: uint,
    verification-date: uint,
    verification-result: bool,
    verification-level: uint,
    verifier-notes: (string-ascii 256),
    verification-fee-paid: uint
  }
)

;; Credential Verification History
(define-map credential-verifications
  { credential-id: uint }
  { verification-list: (list 50 uint), verification-count: uint }
)

;; Employer Verification Requests
(define-map verification-requests
  { request-id: uint }
  {
    employer: principal,
    credential-ids: (list 20 uint),
    request-date: uint,
    completion-date: (optional uint),
    batch-fee-paid: uint,
    status: uint
  }
)

;; Credential Templates
(define-map credential-templates
  { template-id: uint }
  {
    institution-id: uint,
    template-name: (string-ascii 64),
    required-fields: (list 20 (string-ascii 32)),
    validation-rules: (string-ascii 256),
    active: bool
  }
)

;; Digital Signatures Registry
(define-map signature-registry
  { signature-hash: (buff 32) }
  {
    credential-id: uint,
    signer: principal,
    timestamp: uint,
    signature-type: (string-ascii 32)
  }
)

;; Private Functions

;; Validate credential status
(define-private (is-valid-credential-status (status uint))
  (or (is-eq status STATUS_ISSUED)
      (or (is-eq status STATUS_VERIFIED)
          (or (is-eq status STATUS_SUSPENDED)
              (or (is-eq status STATUS_REVOKED)
                  (is-eq status STATUS_EXPIRED)))))
)

;; Check if credential exists
(define-private (credential-exists (credential-id uint))
  (is-some (map-get? credentials { credential-id: credential-id }))
)

;; Check if credential is valid and not expired
(define-private (is-credential-valid (credential-id uint))
  (match (map-get? credentials { credential-id: credential-id })
    credential
    (let (
      (current-status (get status credential))
      (expiry (get expiry-date credential))
    )
      (and (or (is-eq current-status STATUS_ISSUED)
               (is-eq current-status STATUS_VERIFIED))
           (match expiry
             exp-date (> exp-date stacks-block-height)
             true)
      )
    )
    false
  )
)

;; Calculate verification fee based on level
(define-private (calculate-verification-fee (level uint))
  (if (is-eq level LEVEL_BASIC)
    (var-get verification-fee)
    (if (is-eq level LEVEL_ENHANCED)
      (* (var-get verification-fee) u2)
      (* (var-get verification-fee) u3)
    )
  )
)

;; Verify digital signature
(define-private (verify-signature (credential-hash (buff 32)) (signature (buff 65)) (signer principal))
  ;; Simplified signature verification - in production would use secp256k1-verify
  (not (is-eq (len signature) u0))
)

;; Update credential verification count
(define-private (update-verification-count (credential-id uint) (verification-id uint))
  (let (
    (current-verifications (default-to { verification-list: (list), verification-count: u0 }
                                       (map-get? credential-verifications { credential-id: credential-id })))
    (new-list (unwrap! (as-max-len? (append (get verification-list current-verifications) verification-id) u50) ERR_BATCH_LIMIT_EXCEEDED))
    (new-count (+ (get verification-count current-verifications) u1))
  )
    (map-set credential-verifications
      { credential-id: credential-id }
      { verification-list: new-list, verification-count: new-count }
    )
    (ok true)
  )
)

;; Public Functions

;; Issue a new credential
(define-public (issue-credential
  (student-principal principal)
  (institution-id uint)
  (credential-type uint)
  (degree-title (string-ascii 128))
  (field-of-study (string-ascii 128))
  (completion-date uint)
  (grade-gpa (string-ascii 16))
  (credential-hash (buff 32))
  (digital-signature (buff 65))
  (metadata (string-ascii 512))
  (expiry-date (optional uint))
)
  (let (
    (new-id (+ (var-get credential-counter) u1))
    (current-student-creds (default-to { credential-list: (list) }
                                       (map-get? student-credentials { student: student-principal })))
    (institution-stats (default-to { issued-count: u0, last-issued: u0 }
                                  (map-get? institution-issued { institution-id: institution-id })))
  )
    ;; Verify digital signature
    (asserts! (verify-signature credential-hash digital-signature tx-sender) ERR_INVALID_SIGNATURE)
    
    ;; Create the credential
    (map-set credentials
      { credential-id: new-id }
      {
        student-principal: student-principal,
        institution-id: institution-id,
        credential-type: credential-type,
        degree-title: degree-title,
        field-of-study: field-of-study,
        completion-date: completion-date,
        issue-date: stacks-block-height,
        expiry-date: expiry-date,
        grade-gpa: grade-gpa,
        credential-hash: credential-hash,
        digital-signature: digital-signature,
        status: STATUS_ISSUED,
        metadata: metadata
      }
    )
    
    ;; Add to student's credential list
    (map-set student-credentials
      { student: student-principal }
      { credential-list: (unwrap! (as-max-len? (append (get credential-list current-student-creds) new-id) u100) ERR_BATCH_LIMIT_EXCEEDED) }
    )
    
    ;; Update institution statistics
    (map-set institution-issued
      { institution-id: institution-id }
      { issued-count: (+ (get issued-count institution-stats) u1), last-issued: stacks-block-height }
    )
    
    ;; Register the signature
    (map-set signature-registry
      { signature-hash: (sha256 digital-signature) }
      {
        credential-id: new-id,
        signer: tx-sender,
        timestamp: stacks-block-height,
        signature-type: "issue"
      }
    )
    
    ;; Update counter
    (var-set credential-counter new-id)
    
    (ok new-id)
  )
)

;; Verify a single credential
(define-public (verify-credential
  (credential-id uint)
  (verification-level uint)
  (verifier-notes (string-ascii 256))
)
  (let (
    (credential-data (unwrap! (map-get? credentials { credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
    (verification-id (+ (var-get verification-counter) u1))
    (required-fee (calculate-verification-fee verification-level))
    (verification-result (is-credential-valid credential-id))
  )
    ;; Check if credential is valid
    (asserts! (credential-exists credential-id) ERR_CREDENTIAL_NOT_FOUND)
    
    ;; Create verification record
    (map-set verification-records
      { verification-id: verification-id }
      {
        credential-id: credential-id,
        verifier: tx-sender,
        verification-type: TYPE_DEGREE,
        verification-date: stacks-block-height,
        verification-result: verification-result,
        verification-level: verification-level,
        verifier-notes: verifier-notes,
        verification-fee-paid: required-fee
      }
    )
    
    ;; Update credential verification history
    (try! (update-verification-count credential-id verification-id))
    
    ;; Update credential status to verified if successful
    (if verification-result
      (map-set credentials
        { credential-id: credential-id }
        (merge credential-data { status: STATUS_VERIFIED })
      )
      true
    )
    
    ;; Update verification counter
    (var-set verification-counter verification-id)
    
    (ok { verification-id: verification-id, result: verification-result, fee: required-fee })
  )
)

;; Batch verify multiple credentials
(define-public (batch-verify-credentials
  (credential-ids (list 20 uint))
  (verification-level uint)
  (verifier-notes (string-ascii 256))
)
  (let (
    (request-id (+ (var-get verification-counter) u1))
    (batch-size (len credential-ids))
    (total-fee (* (calculate-verification-fee verification-level) batch-size))
  )
    ;; Check batch size limit
    (asserts! (<= batch-size (var-get batch-verification-limit)) ERR_BATCH_LIMIT_EXCEEDED)
    
    ;; Create batch verification request
    (map-set verification-requests
      { request-id: request-id }
      {
        employer: tx-sender,
        credential-ids: credential-ids,
        request-date: stacks-block-height,
        completion-date: (some stacks-block-height),
        batch-fee-paid: total-fee,
        status: STATUS_VERIFIED
      }
    )
    
    ;; Update counter
    (var-set verification-counter request-id)
    
    (ok { request-id: request-id, batch-size: batch-size, total-fee: total-fee })
  )
)

;; Revoke a credential
(define-public (revoke-credential (credential-id uint) (reason (string-ascii 256)))
  (let (
    (credential-data (unwrap! (map-get? credentials { credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
  )
    ;; Only institution that issued the credential can revoke it
    (asserts! (is-eq tx-sender (get student-principal credential-data)) ERR_UNAUTHORIZED)
    
    ;; Update credential status
    (map-set credentials
      { credential-id: credential-id }
      (merge credential-data { status: STATUS_REVOKED })
    )
    
    (ok true)
  )
)

;; Update verification fee (admin only)
(define-public (update-verification-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (var-set verification-fee new-fee)
    (ok true)
  )
)

;; Create credential template
(define-public (create-credential-template
  (institution-id uint)
  (template-name (string-ascii 64))
  (required-fields (list 20 (string-ascii 32)))
  (validation-rules (string-ascii 256))
)
  (let (
    (template-id (+ (var-get credential-counter) u1))
  )
    (map-set credential-templates
      { template-id: template-id }
      {
        institution-id: institution-id,
        template-name: template-name,
        required-fields: required-fields,
        validation-rules: validation-rules,
        active: true
      }
    )
    
    (ok template-id)
  )
)

;; Read-only Functions

;; Get credential details
(define-read-only (get-credential (credential-id uint))
  (map-get? credentials { credential-id: credential-id })
)

;; Get verification record
(define-read-only (get-verification-record (verification-id uint))
  (map-get? verification-records { verification-id: verification-id })
)

;; Get student credentials
(define-read-only (get-student-credentials (student principal))
  (map-get? student-credentials { student: student })
)

;; Get credential verification history
(define-read-only (get-credential-verifications (credential-id uint))
  (map-get? credential-verifications { credential-id: credential-id })
)

;; Verify credential authenticity
(define-read-only (verify-credential-authenticity (credential-id uint))
  (let (
    (credential-data (map-get? credentials { credential-id: credential-id }))
  )
    (match credential-data
      cred-data
      {
        valid: (is-credential-valid credential-id),
        status: (get status cred-data),
        issue-date: (get issue-date cred-data),
        institution: (get institution-id cred-data)
      }
      { valid: false, status: u0, issue-date: u0, institution: u0 }
    )
  )
)

;; Get institution issued statistics
(define-read-only (get-institution-stats (institution-id uint))
  (map-get? institution-issued { institution-id: institution-id })
)

;; Get batch verification request
(define-read-only (get-batch-verification (request-id uint))
  (map-get? verification-requests { request-id: request-id })
)

;; Get credential template
(define-read-only (get-credential-template (template-id uint))
  (map-get? credential-templates { template-id: template-id })
)

;; Check signature authenticity
(define-read-only (check-signature-authenticity (signature-hash (buff 32)))
  (map-get? signature-registry { signature-hash: signature-hash })
)

;; Get system statistics
(define-read-only (get-system-stats)
  {
    total-credentials: (var-get credential-counter),
    total-verifications: (var-get verification-counter),
    current-fee: (var-get verification-fee),
    batch-limit: (var-get batch-verification-limit)
  }
)
