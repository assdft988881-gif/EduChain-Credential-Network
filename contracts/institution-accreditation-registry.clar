;; Institution Accreditation Registry
;; A comprehensive registry for verifying legitimate educational institutions
;; and their accreditation status globally

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u1001))
(define-constant ERR_INSTITUTION_NOT_FOUND (err u1002))
(define-constant ERR_ALREADY_REGISTERED (err u1003))
(define-constant ERR_INVALID_STATUS (err u1004))
(define-constant ERR_ACCREDITOR_NOT_FOUND (err u1005))
(define-constant ERR_INVALID_EXPIRY (err u1006))
(define-constant ERR_EXPIRED_ACCREDITATION (err u1007))

;; Institution Status Codes
(define-constant STATUS_PENDING u0)
(define-constant STATUS_ACTIVE u1)
(define-constant STATUS_SUSPENDED u2)
(define-constant STATUS_REVOKED u3)
(define-constant STATUS_EXPIRED u4)

;; Data Variables
(define-data-var institution-counter uint u0)
(define-data-var accreditor-counter uint u0)
(define-data-var registry-fee uint u1000000) ;; 1 STX in microSTX

;; Data Maps

;; Institution Registry
(define-map institutions
  { institution-id: uint }
  {
    name: (string-ascii 256),
    country-code: (string-ascii 3),
    website: (string-ascii 256),
    institution-type: (string-ascii 64),
    founded-year: uint,
    owner: principal,
    status: uint,
    registration-date: uint,
    last-updated: uint
  }
)

;; Institution Name to ID mapping
(define-map institution-names
  { name: (string-ascii 256) }
  { institution-id: uint }
)

;; Accrediting Bodies Registry
(define-map accrediting-bodies
  { accreditor-id: uint }
  {
    name: (string-ascii 256),
    country-code: (string-ascii 3),
    website: (string-ascii 256),
    scope: (string-ascii 128),
    recognized-by: (string-ascii 128),
    status: uint,
    registration-date: uint
  }
)

;; Accreditations Map
(define-map accreditations
  { institution-id: uint, accreditor-id: uint }
  {
    accreditation-type: (string-ascii 64),
    accreditation-level: (string-ascii 32),
    issue-date: uint,
    expiry-date: uint,
    status: uint,
    certificate-hash: (buff 32),
    renewal-count: uint
  }
)

;; Institution Accreditation List
(define-map institution-accreditations
  { institution-id: uint }
  { accreditor-list: (list 20 uint) }
)

;; Regional Recognition Map
(define-map regional-recognitions
  { region: (string-ascii 64) }
  { recognized-accreditors: (list 50 uint) }
)

;; Registry Statistics
(define-map registry-stats
  { stat-type: (string-ascii 32) }
  { count: uint, last-updated: uint }
)

;; Private Functions

;; Validate institution status
(define-private (is-valid-status (status uint))
  (or (is-eq status STATUS_PENDING)
      (or (is-eq status STATUS_ACTIVE)
          (or (is-eq status STATUS_SUSPENDED)
              (or (is-eq status STATUS_REVOKED)
                  (is-eq status STATUS_EXPIRED)))))
)

;; Check if institution exists
(define-private (institution-exists (institution-id uint))
  (is-some (map-get? institutions { institution-id: institution-id }))
)

;; Check if accreditor exists
(define-private (accreditor-exists (accreditor-id uint))
  (is-some (map-get? accrediting-bodies { accreditor-id: accreditor-id }))
)

;; Check if accreditation is valid and not expired
(define-private (is-accreditation-valid (institution-id uint) (accreditor-id uint))
  (match (map-get? accreditations { institution-id: institution-id, accreditor-id: accreditor-id })
    accreditation
    (and (is-eq (get status accreditation) STATUS_ACTIVE)
         (> (get expiry-date accreditation) stacks-block-height))
    false
  )
)

;; Update registry statistics
(define-private (update-registry-stats (stat-type (string-ascii 32)))
  (let (
    (current-stat (default-to { count: u0, last-updated: u0 }
                               (map-get? registry-stats { stat-type: stat-type })))
    (new-count (+ (get count current-stat) u1))
  )
    (map-set registry-stats
      { stat-type: stat-type }
      { count: new-count, last-updated: stacks-block-height }
    )
  )
)

;; Public Functions

;; Register a new educational institution
(define-public (register-institution
  (name (string-ascii 256))
  (country-code (string-ascii 3))
  (website (string-ascii 256))
  (institution-type (string-ascii 64))
  (founded-year uint)
)
  (let (
    (new-id (+ (var-get institution-counter) u1))
    (existing-name (map-get? institution-names { name: name }))
  )
    ;; Check if institution name already exists
    (asserts! (is-none existing-name) ERR_ALREADY_REGISTERED)
    
    ;; Register the institution
    (map-set institutions
      { institution-id: new-id }
      {
        name: name,
        country-code: country-code,
        website: website,
        institution-type: institution-type,
        founded-year: founded-year,
        owner: tx-sender,
        status: STATUS_PENDING,
        registration-date: stacks-block-height,
        last-updated: stacks-block-height
      }
    )
    
    ;; Map name to ID
    (map-set institution-names { name: name } { institution-id: new-id })
    
    ;; Initialize empty accreditation list
    (map-set institution-accreditations
      { institution-id: new-id }
      { accreditor-list: (list) }
    )
    
    ;; Update counter and stats
    (var-set institution-counter new-id)
    (update-registry-stats "institutions")
    
    (ok new-id)
  )
)

;; Register an accrediting body
(define-public (register-accrediting-body
  (name (string-ascii 256))
  (country-code (string-ascii 3))
  (website (string-ascii 256))
  (scope (string-ascii 128))
  (recognized-by (string-ascii 128))
)
  (let (
    (new-id (+ (var-get accreditor-counter) u1))
  )
    ;; Only contract owner can register accrediting bodies
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    ;; Register the accrediting body
    (map-set accrediting-bodies
      { accreditor-id: new-id }
      {
        name: name,
        country-code: country-code,
        website: website,
        scope: scope,
        recognized-by: recognized-by,
        status: STATUS_ACTIVE,
        registration-date: stacks-block-height
      }
    )
    
    ;; Update counter and stats
    (var-set accreditor-counter new-id)
    (update-registry-stats "accreditors")
    
    (ok new-id)
  )
)

;; Grant accreditation to an institution
(define-public (grant-accreditation
  (institution-id uint)
  (accreditor-id uint)
  (accreditation-type (string-ascii 64))
  (accreditation-level (string-ascii 32))
  (expiry-date uint)
  (certificate-hash (buff 32))
)
  (let (
    (accreditor-data (unwrap! (map-get? accrediting-bodies { accreditor-id: accreditor-id }) ERR_ACCREDITOR_NOT_FOUND))
    (institution-data (unwrap! (map-get? institutions { institution-id: institution-id }) ERR_INSTITUTION_NOT_FOUND))
    (current-accreditations (default-to { accreditor-list: (list) }
                                       (map-get? institution-accreditations { institution-id: institution-id })))
  )
    ;; Check if institution and accreditor exist
    (asserts! (institution-exists institution-id) ERR_INSTITUTION_NOT_FOUND)
    (asserts! (accreditor-exists accreditor-id) ERR_ACCREDITOR_NOT_FOUND)
    
    ;; Check if expiry date is in the future
    (asserts! (> expiry-date stacks-block-height) ERR_INVALID_EXPIRY)
    
    ;; Store the accreditation
    (map-set accreditations
      { institution-id: institution-id, accreditor-id: accreditor-id }
      {
        accreditation-type: accreditation-type,
        accreditation-level: accreditation-level,
        issue-date: stacks-block-height,
        expiry-date: expiry-date,
        status: STATUS_ACTIVE,
        certificate-hash: certificate-hash,
        renewal-count: u0
      }
    )
    
    ;; Update institution's accreditation list
    (map-set institution-accreditations
      { institution-id: institution-id }
      { accreditor-list: (unwrap! (as-max-len? (append (get accreditor-list current-accreditations) accreditor-id) u20) ERR_UNAUTHORIZED) }
    )
    
    ;; Update institution status to active if it was pending
    (if (is-eq (get status institution-data) STATUS_PENDING)
      (map-set institutions
        { institution-id: institution-id }
        (merge institution-data { status: STATUS_ACTIVE, last-updated: stacks-block-height })
      )
      true
    )
    
    ;; Update stats
    (update-registry-stats "accreditations")
    
    (ok true)
  )
)

;; Update institution status (admin function)
(define-public (update-institution-status (institution-id uint) (new-status uint))
  (let (
    (institution-data (unwrap! (map-get? institutions { institution-id: institution-id }) ERR_INSTITUTION_NOT_FOUND))
  )
    ;; Only contract owner can update status
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (is-valid-status new-status) ERR_INVALID_STATUS)
    
    ;; Update the institution status
    (map-set institutions
      { institution-id: institution-id }
      (merge institution-data { status: new-status, last-updated: stacks-block-height })
    )
    
    (ok true)
  )
)

;; Renew accreditation
(define-public (renew-accreditation
  (institution-id uint)
  (accreditor-id uint)
  (new-expiry-date uint)
  (certificate-hash (buff 32))
)
  (let (
    (accreditation-data (unwrap! (map-get? accreditations { institution-id: institution-id, accreditor-id: accreditor-id }) ERR_INSTITUTION_NOT_FOUND))
  )
    ;; Check if new expiry date is in the future
    (asserts! (> new-expiry-date stacks-block-height) ERR_INVALID_EXPIRY)
    
    ;; Update the accreditation
    (map-set accreditations
      { institution-id: institution-id, accreditor-id: accreditor-id }
      (merge accreditation-data {
        expiry-date: new-expiry-date,
        certificate-hash: certificate-hash,
        renewal-count: (+ (get renewal-count accreditation-data) u1)
      })
    )
    
    (ok true)
  )
)

;; Read-only Functions

;; Get institution details
(define-read-only (get-institution (institution-id uint))
  (map-get? institutions { institution-id: institution-id })
)

;; Get accrediting body details
(define-read-only (get-accrediting-body (accreditor-id uint))
  (map-get? accrediting-bodies { accreditor-id: accreditor-id })
)

;; Get accreditation details
(define-read-only (get-accreditation (institution-id uint) (accreditor-id uint))
  (map-get? accreditations { institution-id: institution-id, accreditor-id: accreditor-id })
)

;; Verify if institution is accredited
(define-read-only (is-institution-accredited (institution-id uint))
  (let (
    (institution-data (map-get? institutions { institution-id: institution-id }))
    (accreditation-list (map-get? institution-accreditations { institution-id: institution-id }))
  )
    (and (is-some institution-data)
         (is-eq (get status (unwrap-panic institution-data)) STATUS_ACTIVE)
         (is-some accreditation-list)
         (> (len (get accreditor-list (unwrap-panic accreditation-list))) u0))
  )
)

;; Get institution by name
(define-read-only (get-institution-by-name (name (string-ascii 256)))
  (match (map-get? institution-names { name: name })
    name-data (map-get? institutions { institution-id: (get institution-id name-data) })
    none
  )
)

;; Get registry statistics
(define-read-only (get-registry-stats (stat-type (string-ascii 32)))
  (map-get? registry-stats { stat-type: stat-type })
)

;; Get all accreditations for an institution
(define-read-only (get-institution-accreditations (institution-id uint))
  (map-get? institution-accreditations { institution-id: institution-id })
)

;; Get current counters
(define-read-only (get-counters)
  {
    institutions: (var-get institution-counter),
    accreditors: (var-get accreditor-counter),
    registry-fee: (var-get registry-fee)
  }
)
