;; unalterable-folio-mechanism

;; ========================================
;; PRINCIPAL DEFINITIONS
;; ========================================
(define-constant PROTOCOL_OWNER tx-sender)

;; ========================================
;; ERROR CONSTANTS
;; ========================================
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402)) 
(define-constant ERR_TITLE_VIOLATION (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_CALLER_NOT_AUTHORIZED (err u405))
(define-constant ERR_CATEGORY_VIOLATION (err u406))
(define-constant ERR_OPERATION_FORBIDDEN (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_VALIDATION_ERROR (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_TRACKING_ENABLED (err u411))
(define-constant ERR_TRACKING_DISABLED (err u412))

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map vault-entry-store
  { entry-id: uint }
  {
    title: (string-ascii 64),
    owner: principal,
    value: uint,
    creation-block: uint,
    category: (string-ascii 32),
    description: (string-ascii 128),
    tags: (list 10 (string-ascii 32))
  }
)

(define-map access-control-matrix
  { entry-id: uint, accessor: principal }
  { 
    is-allowed: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

(define-map observer-tracking-map
  { observer: principal, entry-id: uint }
  {
    tracking-initiated: uint,
    last-tracking-update: uint
  }
)

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var entry-counter uint u0)

;; ========================================
;; ACCESS CONTROL MANAGEMENT
;; ========================================

(define-public (authorize-accessor (entry-id uint) (accessor principal))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-control-matrix
      { entry-id: entry-id, accessor: accessor }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-accessor (entry-id uint) (accessor principal))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-matrix { entry-id: entry-id, accessor: accessor }) ERR_CALLER_NOT_AUTHORIZED))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-control-matrix { entry-id: entry-id, accessor: accessor })
    (if (is-tracking-enabled entry-id accessor)
      (map-delete observer-tracking-map { observer: accessor, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; ENTRY MODIFICATION
;; ========================================

(define-public (update-entry-data (entry-id uint) (new-title (string-ascii 64)) (new-value uint) 
                                           (new-category (string-ascii 32)) (new-description (string-ascii 128)) 
                                           (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner entry-record) tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (> (len new-title) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len new-title) u65) ERR_TITLE_VIOLATION)
    (asserts! (> new-value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-category) u0) ERR_CATEGORY_VIOLATION)
    (asserts! (< (len new-category) u33) ERR_CATEGORY_VIOLATION)
    (asserts! (> (len new-description) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len new-description) u129) ERR_TITLE_VIOLATION)
    (asserts! (validate-tag-list new-tags) ERR_TITLE_VIOLATION)

    (map-set vault-entry-store
      { entry-id: entry-id }
      (merge entry-record { 
        title: new-title, 
        value: new-value, 
        category: new-category, 
        description: new-description, 
        tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ENTRY DELETION
;; ========================================

(define-public (remove-vault-entry (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner entry-record) tx-sender) ERR_CALLER_NOT_AUTHORIZED)

    (map-delete vault-entry-store { entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; TRACKING MANAGEMENT
;; ========================================

(define-public (enable-entry-tracking (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-tracking-enabled entry-id tx-sender)) ERR_TRACKING_ENABLED)

    (map-insert observer-tracking-map
      { observer: tx-sender, entry-id: entry-id }
      {
        tracking-initiated: block-height,
        last-tracking-update: block-height
      }
    )
    (ok true)
  )
)

(define-public (disable-entry-tracking (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-tracking-enabled entry-id tx-sender) ERR_TRACKING_DISABLED)

    (map-delete observer-tracking-map { observer: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; ADVANCED VALIDATION OPERATIONS
;; ========================================

(define-public (perform-cryptographic-validation (entry-id uint) (validation-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-matrix { entry-id: entry-id, accessor: tx-sender }) ERR_ACCESS_DENIED))
      (computed-hash (+ entry-id block-height (get value entry-record)))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-label) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len operation-label) u33) ERR_TITLE_VIOLATION)
    (asserts! (> validation-code u0) ERR_VALIDATION_ERROR)

    (asserts! (is-eq (mod computed-hash u1000) (mod validation-code u1000)) ERR_VALIDATION_ERROR)

    (map-set access-control-matrix
      { entry-id: entry-id, accessor: tx-sender }
      (merge access-record { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (log-access-event (entry-id uint) (event-type (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len event-type) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len event-type) u33) ERR_TITLE_VIOLATION)
    (asserts! (> (len event-description) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len event-description) u97) ERR_TITLE_VIOLATION)

    (map-set access-control-matrix
      { entry-id: entry-id, accessor: tx-sender }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)


;; ========================================
;; PRIVATE VALIDATION UTILITIES
;; ========================================

(define-private (does-entry-exist (entry-id uint))
  (is-some (map-get? vault-entry-store { entry-id: entry-id }))
)

(define-private (is-owner-of-entry (entry-id uint) (caller principal))
  (match (map-get? vault-entry-store { entry-id: entry-id })
    entry-record (is-eq (get owner entry-record) caller)
    false
  )
)

(define-private (is-principal-valid (caller principal))
  (not (is-eq caller 'ST000000000000000000002AMW42H))
)

(define-private (has-access-rights (entry-id uint) (accessor principal))
  (match (map-get? access-control-matrix { entry-id: entry-id, accessor: accessor })
    access-record (get is-allowed access-record)
    false
  )
)

(define-private (is-tracking-enabled (entry-id uint) (observer principal))
  (is-some (map-get? observer-tracking-map { observer: observer, entry-id: entry-id }))
)

;; ========================================
;; TAG VALIDATION HELPERS
;; ========================================

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; READ-ONLY FUNCTIONS
;; ========================================

(define-read-only (get-tracking-status (entry-id uint))
  (ok (is-tracking-enabled entry-id tx-sender))
)

(define-read-only (get-access-status (entry-id uint) (accessor principal))
  (ok (has-access-rights entry-id accessor))
)

;; ========================================
;; PUBLIC ENTRY CREATION
;; ========================================

(define-public (create-vault-entry (title (string-ascii 64)) (value uint) (category (string-ascii 32)) 
                                      (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len title) u65) ERR_TITLE_VIOLATION)
    (asserts! (> value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len category) u0) ERR_CATEGORY_VIOLATION)
    (asserts! (< (len category) u33) ERR_CATEGORY_VIOLATION)
    (asserts! (> (len description) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len description) u129) ERR_TITLE_VIOLATION)
    (asserts! (validate-tag-list tags) ERR_TITLE_VIOLATION)

    (map-insert vault-entry-store
      { entry-id: new-entry-id }
      {
        title: title,
        owner: tx-sender,
        value: value,
        creation-block: block-height,
        category: category,
        description: description,
        tags: tags
      }
    )

    (map-insert access-control-matrix
      { entry-id: new-entry-id, accessor: tx-sender }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set entry-counter new-entry-id)
    (ok new-entry-id)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER
;; ========================================

(define-public (transfer-entry-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (is-principal-valid new-owner) ERR_INVALID_PRINCIPAL)

    (map-set vault-entry-store
      { entry-id: entry-id }
      (merge entry-record { owner: new-owner })
    )

    (map-set access-control-matrix
      { entry-id: entry-id, accessor: new-owner }
      {
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION
;; ========================================

(define-public (validate-entry-integrity (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (owner-access (map-get? access-control-matrix { entry-id: entry-id, accessor: (get owner entry-record) }))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)

    (asserts! (is-some owner-access) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get title entry-record)) u0) (< (len (get title entry-record)) u65)) ERR_TITLE_VIOLATION)
    (asserts! (and (> (get value entry-record) u0) (< (get value entry-record) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get category entry-record)) u0) (< (len (get category entry-record)) u33)) ERR_CATEGORY_VIOLATION)
    (asserts! (and (> (len (get description entry-record)) u0) (< (len (get description entry-record)) u129)) ERR_TITLE_VIOLATION)
    (asserts! (validate-tag-list (get tags entry-record)) ERR_TITLE_VIOLATION)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE
;; ========================================

(define-public (admin-ownership-override (entry-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OWNER) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-principal-valid new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len justification) u0) ERR_TITLE_VIOLATION)
    (asserts! (< (len justification) u65) ERR_TITLE_VIOLATION)
    (asserts! (not (is-eq new-owner (get owner entry-record))) ERR_VALIDATION_ERROR)

    (map-set vault-entry-store
      { entry-id: entry-id }
      (merge entry-record { owner: new-owner })
    )

    (map-set access-control-matrix
      { entry-id: entry-id, accessor: new-owner }
      {
        is-allowed: true,
        authorized-by: PROTOCOL_OWNER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; BULK ACCESS REVOCATION
;; ========================================

(define-public (revoke-all-access-rights (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entry-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)

    (map-set access-control-matrix
      { entry-id: entry-id, accessor: tx-sender }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

