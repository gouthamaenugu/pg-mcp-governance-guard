/-
  Main.lean (`pg_guard_lean`)
  CLI entry point for the formally verified PostgreSQL 18 governance guard.
  Reads `pg.guard.input.v1` JSON from a file path or `-` (stdin), executes
  `PgMcpGuard.authorize`, and emits canonical `pg.guard.decision.v1` JSON
  with `decision_sha256` computed over canonical JSON omitting `decision_sha256`.
-/
import PgMcpGuard.Sha256
import PgMcpGuard.Spec

namespace Cli

open PgMcpGuard

/-! ## Generic Helpers -/

private partial def msort {α : Type} (lt : α → α → Bool) : List α → List α
  | [] => []
  | [x] => [x]
  | xs =>
    let rec split (a b : List α) : List α → List α × List α
      | [] => (a, b)
      | [x] => (x :: a, b)
      | x :: y :: rest => split (x :: a) (y :: b) rest
    let rec merge (acc : List α) : List α → List α → List α
      | [], ys => acc.reverse ++ ys
      | xs, [] => acc.reverse ++ xs
      | x :: xs', y :: ys' =>
        if lt y x then merge (y :: acc) (x :: xs') ys'
        else merge (x :: acc) xs' (y :: ys')
    let (l, r) := split [] [] xs
    merge [] (msort lt l) (msort lt r)

private def hex4Escape (n : Nat) : String :=
  "\\u" ++ String.ofList [
    hexDigitLower ((n >>> 12) &&& 0xF),
    hexDigitLower ((n >>> 8) &&& 0xF),
    hexDigitLower ((n >>> 4) &&& 0xF),
    hexDigitLower (n &&& 0xF)
  ]

/-! ## Strict UTF-8 Decoder & Canonical JSON -/

inductive JVal where
  | null
  | bool (v : Bool)
  | int (v : Int)
  | floatNum
  | str (v : String)
  | arr (v : List JVal)
  | obj (v : List (String × JVal))

private def isCont (b : UInt8) : Bool := (b &&& 0xC0) == 0x80

private partial def decodeUtf8Loop (raw : ByteArray) (i : Nat) (acc : List Char) :
    Except String String :=
  if i >= raw.size then .ok (String.ofList acc.reverse)
  else
    let b0 := raw[i]!
    if b0 < 0x80 then
      decodeUtf8Loop raw (i + 1) (Char.ofNat b0.toNat :: acc)
    else if (b0 &&& 0xE0) == 0xC0 then
      if i + 1 >= raw.size then .error "invalid UTF-8"
      else
        let b1 := raw[i + 1]!
        if b0 < 0xC2 || !isCont b1 then .error "invalid UTF-8"
        else
          let cp := ((b0 &&& 0x1F).toNat <<< 6) ||| (b1 &&& 0x3F).toNat
          decodeUtf8Loop raw (i + 2) (Char.ofNat cp :: acc)
    else if (b0 &&& 0xF0) == 0xE0 then
      if i + 2 >= raw.size then .error "invalid UTF-8"
      else
        let b1 := raw[i + 1]!; let b2 := raw[i + 2]!
        if !isCont b1 || !isCont b2 || (b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0) then
          .error "invalid UTF-8"
        else
          let cp := ((b0 &&& 0x0F).toNat <<< 12) ||| ((b1 &&& 0x3F).toNat <<< 6) ||| (b2 &&& 0x3F).toNat
          decodeUtf8Loop raw (i + 3) (Char.ofNat cp :: acc)
    else if (b0 &&& 0xF8) == 0xF0 then
      if i + 3 >= raw.size then .error "invalid UTF-8"
      else
        let b1 := raw[i + 1]!; let b2 := raw[i + 2]!; let b3 := raw[i + 3]!
        if !isCont b1 || !isCont b2 || !isCont b3 ||
           (b0 == 0xF0 && b1 < 0x90) || b0 > 0xF4 || (b0 == 0xF4 && b1 >= 0x90) then
          .error "invalid UTF-8"
        else
          let cp := ((b0 &&& 0x07).toNat <<< 18) ||| ((b1 &&& 0x3F).toNat <<< 12) |||
                    ((b2 &&& 0x3F).toNat <<< 6) ||| (b3 &&& 0x3F).toNat
          decodeUtf8Loop raw (i + 4) (Char.ofNat cp :: acc)
    else .error "invalid UTF-8"

private def decodeUtf8Strict (raw : ByteArray) : Except String String :=
  decodeUtf8Loop raw 0 []

private def escapeChars (acc : String) : List Char → String
  | [] => acc ++ "\""
  | c :: rest =>
    let cp := c.toNat
    let piece :=
      if c == '"' then "\\\""
      else if c == '\\' then "\\\\"
      else if cp == 0x08 then "\\b"
      else if cp == 0x0C then "\\f"
      else if cp == 0x0A then "\\n"
      else if cp == 0x0D then "\\r"
      else if cp == 0x09 then "\\t"
      else if cp < 0x20 then hex4Escape cp
      else if cp < 0x80 then String.singleton c
      else if cp <= 0xFFFF then hex4Escape cp
      else
        let v := cp - 0x10000
        hex4Escape (0xD800 + (v >>> 10)) ++ hex4Escape (0xDC00 + (v &&& 0x3FF))
    escapeChars (acc ++ piece) rest

private def escapeJsonString (s : String) : String :=
  escapeChars "\"" s.toList

private partial def canonicalJsonStr : JVal → String
  | .null => "null"
  | .bool true => "true"
  | .bool false => "false"
  | .int v => toString v
  | .floatNum => "0.0"
  | .str s => escapeJsonString s
  | .arr xs => "[" ++ String.intercalate "," (xs.map canonicalJsonStr) ++ "]"
  | .obj kvs =>
    let sorted := msort (fun a b => a.1 < b.1) kvs
    let parts := sorted.map (fun (k, v) => escapeJsonString k ++ ":" ++ canonicalJsonStr v)
    "{" ++ String.intercalate "," parts ++ "}"

/-! ## Strict JSON Parser over Validated UTF-8 `ByteArray` -/

private def parseHexDigit (b : UInt8) : Option Nat :=
  if 48 <= b && b <= 57 then some (b.toNat - 48)
  else if 65 <= b && b <= 70 then some (b.toNat - 55)
  else if 97 <= b && b <= 102 then some (b.toNat - 87)
  else none

private def parseHex4 (bs : ByteArray) (p : Nat) : Except String (Nat × Nat) :=
  if p + 4 > bs.size then .error "unterminated unicode escape"
  else match parseHexDigit bs[p]!, parseHexDigit bs[p + 1]!, parseHexDigit bs[p + 2]!, parseHexDigit bs[p + 3]! with
    | some d0, some d1, some d2, some d3 =>
      .ok (((d0 * 16 + d1) * 16 + d2) * 16 + d3, p + 4)
    | _, _, _, _ => .error "invalid unicode escape"

private partial def skipWs (bs : ByteArray) (i : Nat) : Nat :=
  if i < bs.size then
    let b := bs[i]!
    if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D then skipWs bs (i + 1) else i
  else i

private partial def parseJsonStrLoop (bs : ByteArray) (i : Nat) (raw : ByteArray) (acc : String) :
    Except String (String × Nat) :=
  if i >= bs.size then .error "unterminated JSON string"
  else
    let b := bs[i]!
    if b == 0x22 then
      if raw.isEmpty then .ok (acc, i + 1)
      else match decodeUtf8Strict raw with
        | .ok s => .ok (acc ++ s, i + 1)
        | .error e => .error e
    else if b < 0x20 then .error "control character in JSON string"
    else if b == 0x5C then do
      let acc' ← if raw.isEmpty then .ok acc else do pure (acc ++ (← decodeUtf8Strict raw))
      let i1 := i + 1
      if i1 >= bs.size then throw "unterminated escape"
      let esc := bs[i1]!
      let i2 := i1 + 1
      if esc == 0x22 then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push '"')
      else if esc == 0x5C then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push '\\')
      else if esc == 0x2F then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push '/')
      else if esc == 0x62 then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push (Char.ofNat 0x08))
      else if esc == 0x66 then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push (Char.ofNat 0x0C))
      else if esc == 0x6E then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push '\n')
      else if esc == 0x72 then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push '\r')
      else if esc == 0x74 then parseJsonStrLoop bs i2 ByteArray.empty (acc'.push '\t')
      else if esc == 0x75 then
        let (u1, p1) ← parseHex4 bs i2
        if 0xD800 <= u1 && u1 <= 0xDBFF then
          if p1 + 2 > bs.size || bs[p1]! != 0x5C || bs[p1 + 1]! != 0x75 then
            throw "unpaired surrogate"
          let (u2, p2) ← parseHex4 bs (p1 + 2)
          if !(0xDC00 <= u2 && u2 <= 0xDFFF) then throw "unpaired surrogate"
          let cp := 0x10000 + ((u1 - 0xD800) <<< 10) + (u2 - 0xDC00)
          parseJsonStrLoop bs p2 ByteArray.empty (acc'.push (Char.ofNat cp))
        else if 0xDC00 <= u1 && u1 <= 0xDFFF then
          throw "unpaired surrogate"
        else
          parseJsonStrLoop bs p1 ByteArray.empty (acc'.push (Char.ofNat u1))
      else throw "invalid JSON escape"
    else
      parseJsonStrLoop bs (i + 1) (raw.push b) acc

private def parseJsonStr (bs : ByteArray) (p0 : Nat) : Except String (String × Nat) :=
  if p0 >= bs.size || bs[p0]! != 0x22 then .error "expected string"
  else parseJsonStrLoop bs (p0 + 1) ByteArray.empty ""

private def isDigitByte (b : UInt8) : Bool := 48 <= b && b <= 57

private partial def scanDigits (bs : ByteArray) (i acc : Nat) : Nat × Nat :=
  if i < bs.size && isDigitByte bs[i]! then
    scanDigits bs (i + 1) (acc * 10 + (bs[i]!.toNat - 48))
  else (i, acc)

private def matchBytesAt (bs : ByteArray) (p : Nat) (lit : ByteArray) : Bool :=
  let rec go (i : Nat) : Bool :=
    if i < lit.size then if bs[p + i]! == lit[i]! then go (i + 1) else false
    else true
  p + lit.size <= bs.size && go 0

private def parseJsonNum (bs : ByteArray) (p0 : Nat) : Except String (JVal × Nat) := do
  let neg := p0 < bs.size && bs[p0]! == 0x2D
  let i0 := if neg then p0 + 1 else p0
  if i0 >= bs.size then throw "invalid JSON number"
  let b0 := bs[i0]!
  if b0 == 0x4E || b0 == 0x49 then throw "non-finite JSON number"
  let (i1, acc) ←
    if b0 == 0x30 then
      if i0 + 1 < bs.size && isDigitByte bs[i0 + 1]! then throw "leading zero in JSON number"
      else .ok (i0 + 1, 0)
    else if 49 <= b0 && b0 <= 57 then
      .ok (scanDigits bs i0 0)
    else
      throw "invalid JSON number"
  let (i2, isFloat1) ←
    if i1 < bs.size && bs[i1]! == 0x2E then
      if i1 + 1 >= bs.size || !isDigitByte bs[i1 + 1]! then throw "invalid JSON fraction"
      else .ok ((scanDigits bs (i1 + 1) 0).1, true)
    else .ok (i1, false)
  let (i3, isFloat2) ←
    if i2 < bs.size && (bs[i2]! == 0x65 || bs[i2]! == 0x45) then
      let ie := if i2 + 1 < bs.size && (bs[i2 + 1]! == 0x2B || bs[i2 + 1]! == 0x2D) then i2 + 2 else i2 + 1
      if ie >= bs.size || !isDigitByte bs[ie]! then throw "invalid JSON exponent"
      else .ok ((scanDigits bs ie 0).1, true)
    else .ok (i2, false)
  if isFloat1 || isFloat2 then return (.floatNum, i3)
  return (.int (if neg then -(Int.ofNat acc) else Int.ofNat acc), i3)

private partial def parseJsonVal (bs : ByteArray) (p0 : Nat) : Except String (JVal × Nat) := do
  let p := skipWs bs p0
  if p >= bs.size then throw "unexpected end of JSON"
  let b := bs[p]!
  if b == 0x7B then
    let p1 := skipWs bs (p + 1)
    if p1 < bs.size && bs[p1]! == 0x7D then return (.obj [], p1 + 1)
    parseObj bs p1 []
  else if b == 0x5B then
    let p1 := skipWs bs (p + 1)
    if p1 < bs.size && bs[p1]! == 0x5D then return (.arr [], p1 + 1)
    parseArr bs p1 []
  else if b == 0x22 then
    let (s, p1) ← parseJsonStr bs p
    return (.str s, p1)
  else if b == 0x74 && matchBytesAt bs p "true".toUTF8 then return (.bool true, p + 4)
  else if b == 0x66 && matchBytesAt bs p "false".toUTF8 then return (.bool false, p + 5)
  else if b == 0x6E && matchBytesAt bs p "null".toUTF8 then return (.null, p + 4)
  else if matchBytesAt bs p "NaN".toUTF8 || matchBytesAt bs p "Infinity".toUTF8 then
    throw "non-finite JSON number"
  else
    parseJsonNum bs p
where
  parseObj (bs : ByteArray) (i : Nat) (acc : List (String × JVal)) : Except String (JVal × Nat) := do
    let (k, p1) ← parseJsonStr bs (skipWs bs i)
    if acc.any (fun (ek, _) => ek == k) then throw "duplicate JSON object member"
    let p2 := skipWs bs p1
    if p2 >= bs.size || bs[p2]! != 0x3A then throw "expected ':'"
    let (v, p3) ← parseJsonVal bs (p2 + 1)
    let acc' := (k, v) :: acc
    let p4 := skipWs bs p3
    if p4 >= bs.size then throw "unterminated object"
    if bs[p4]! == 0x7D then return (.obj acc'.reverse, p4 + 1)
    if bs[p4]! != 0x2C then throw "expected ',' or '}'"
    parseObj bs (skipWs bs (p4 + 1)) acc'
  parseArr (bs : ByteArray) (i : Nat) (acc : List JVal) : Except String (JVal × Nat) := do
    let (v, p1) ← parseJsonVal bs i
    let acc' := v :: acc
    let p2 := skipWs bs p1
    if p2 >= bs.size then throw "unterminated array"
    if bs[p2]! == 0x5D then return (.arr acc'.reverse, p2 + 1)
    if bs[p2]! != 0x2C then throw "expected ',' or ']'"
    parseArr bs (skipWs bs (p2 + 1)) acc'

private def readJson (raw : ByteArray) : Except String JVal := do
  let _ ← decodeUtf8Strict raw
  let (v, p) ← parseJsonVal raw 0
  if skipWs raw p != raw.size then throw "trailing data in JSON"
  return v

/-! ## JSON Field Extractors -/

private def objGet? (kvs : List (String × JVal)) (k : String) : Option JVal :=
  match kvs.find? (fun kv => kv.1 == k) with
  | some (_, v) => some v
  | none => none

private def objGetReq (kvs : List (String × JVal)) (k : String) : Except String JVal :=
  match objGet? kvs k with
  | some v => .ok v
  | none => .error s!"missing field '{k}'"

private def asObj (v : JVal) (ctx : String) : Except String (List (String × JVal)) :=
  match v with
  | .obj kvs => .ok kvs
  | _ => .error s!"expected object for {ctx}"

private def asStr (v : JVal) (ctx : String) : Except String String :=
  match v with
  | .str s => .ok s
  | _ => .error s!"expected string for {ctx}"

private def asOptStr (v : JVal) (ctx : String) : Except String String :=
  match v with
  | .str s => .ok s
  | .null => .ok ""
  | _ => .error s!"expected string or null for {ctx}"

private def asBool (v : JVal) (ctx : String) : Except String Bool :=
  match v with
  | .bool b => .ok b
  | _ => .error s!"expected boolean for {ctx}"

private def asStrList (v : JVal) (ctx : String) : Except String (List String) :=
  match v with
  | .arr xs => xs.mapM (fun x => asStr x ctx)
  | _ => .error s!"expected array of strings for {ctx}"

private def objGetStr (kvs : List (String × JVal)) (k : String) : Except String String := do
  asStr (← objGetReq kvs k) k

private def objGetOptStr (kvs : List (String × JVal)) (k : String) : Except String String :=
  match objGet? kvs k with
  | none => .ok ""
  | some v => asOptStr v k

private def objGetBool (kvs : List (String × JVal)) (k : String) : Except String Bool := do
  asBool (← objGetReq kvs k) k

private def objGetStrList (kvs : List (String × JVal)) (k : String) : Except String (List String) := do
  asStrList (← objGetReq kvs k) k

private def decodeWith {α : Type} (f : String → Option α) (s ctx : String) : Except String α :=
  match f s with
  | some v => .ok v
  | none => .error s!"invalid {ctx}: '{s}'"

/-! ## Guard Input Parsing & Decision Serialization -/

private def parseGuardInput (root : JVal) : Except String (PolicyConfig × GuardRequest) := do
  let top ← asObj root "root"
  let schemaVer ← objGetStr top "schema_version"
  if schemaVer != "pg.guard.input.v1" then
    throw s!"unsupported schema_version: '{schemaVer}'"
  let polObj ← asObj (← objGetReq top "policy") "policy"
  let reqObj ← asObj (← objGetReq top "request") "request"
  let callerCap ← decodeWith Capability.ofString? (← objGetStr polObj "caller_cap") "caller_cap"
  let toolCap ← decodeWith Capability.ofString? (← objGetStr polObj "tool_cap") "tool_cap"
  let policyCap ← decodeWith Capability.ofString? (← objGetStr polObj "policy_cap") "policy_cap"
  let policy : PolicyConfig := {
    policyVersion             := ← objGetStr polObj "policy_version"
    sessionPrincipal          := ← objGetStr polObj "session_principal"
    principalAuthenticated    := ← objGetBool polObj "principal_authenticated"
    principalExpired          := ← objGetBool polObj "principal_expired"
    delegatedRole             := ← objGetStr polObj "delegated_role"
    delegatedRoleIsPrivileged := ← objGetBool polObj "delegated_role_is_privileged"
    callerCap                 := callerCap
    callerClusters            := ← objGetStrList polObj "caller_clusters"
    callerRelations           := ← objGetStrList polObj "caller_relations"
    toolCap                   := toolCap
    dispatchedTool            := ← objGetStr polObj "dispatched_tool"
    allowedTools              := ← objGetStrList polObj "allowed_tools"
    policyCap                 := policyCap
    allowedClusters           := ← objGetStrList polObj "allowed_clusters"
    allowedRoles              := ← objGetStrList polObj "allowed_roles"
    catalogRelations          := ← objGetStrList polObj "catalog_relations"
    catalogRevision           := ← objGetStr polObj "catalog_revision"
  }
  let parseStatus ← decodeWith ParseStatus.ofString? (← objGetStr reqObj "parse_status") "parse_status"
  let stmtKind ← decodeWith StmtKind.ofString? (← objGetStr reqObj "stmt_kind") "stmt_kind"
  let flagStrs ← objGetStrList reqObj "side_effect_flags"
  let sideEffectFlags ← flagStrs.mapM (fun s => decodeWith SideEffectFlag.ofString? s "side_effect_flag")
  let req : GuardRequest := {
    clusterAlias        := ← objGetStr reqObj "cluster_alias"
    claimedPrincipal    := ← objGetOptStr reqObj "claimed_principal"
    claimedTool         := ← objGetOptStr reqObj "claimed_tool"
    liveCatalogRevision := ← objGetStr reqObj "live_catalog_revision"
    parseStatus         := parseStatus
    stmtKind            := stmtKind
    explainOptions      := ← objGetStrList reqObj "explain_options"
    referencedRelations := ← objGetStrList reqObj "referenced_relations"
    sideEffectFlags     := sideEffectFlags
    unknownAstNodes     := ← objGetStrList reqObj "unknown_ast_nodes"
  }
  return (policy, req)

private def extractPolicyVersion (root : JVal) : String :=
  match root with
  | .obj top =>
    match objGet? top "policy" with
    | some (.obj pol) =>
      match objGet? pol "policy_version" with
      | some (.str pv) => pv
      | _ => ""
    | _ => ""
  | _ => ""

private def renderDecisionJson (policyVersion : String) (dec : GuardDecision) : JVal :=
  let baseFields : List (String × JVal) := [
    ("schema_version", .str "pg.guard.decision.v1"),
    ("policy_version", .str policyVersion),
    ("decision", .str dec.decision.toStr),
    ("exit_code", .int (Int.ofNat dec.decision.exitCode)),
    ("effective_cap", .str (effectiveCapToStr dec.effectiveCap)),
    ("execution_mode", .str dec.executionMode.toStr),
    ("delegated_role", .str dec.delegatedRole),
    ("reason_code", .str dec.reasonCode),
    ("denied_reasons", .arr (dec.deniedReasons.map JVal.str)),
    ("approved_relations", .arr (dec.approvedRelations.map JVal.str))
  ]
  let digest := sha256Str (canonicalJsonStr (.obj baseFields))
  .obj (("decision_sha256", .str digest) :: baseFields)

private def failClosedOutput (policyVersion detail : String) : UInt32 × JVal :=
  let dec : GuardDecision := {
    decision := .DENY
    effectiveCap := none
    executionMode := .Denied
    delegatedRole := ""
    reasonCode := "invalid_guard_input"
    deniedReasons := sortDedupStrings ["invalid_guard_input", detail]
    approvedRelations := []
  }
  (1, renderDecisionJson policyVersion dec)

private def evalGuardBytes (raw : ByteArray) : UInt32 × JVal :=
  match readJson raw with
  | .error msg => failClosedOutput "" msg
  | .ok root =>
    let pv := extractPolicyVersion root
    match parseGuardInput root with
    | .error msg => failClosedOutput pv msg
    | .ok (policy, req) =>
      let dec := authorize policy req
      let code : UInt32 := if dec.decision == .ALLOW then 0 else 1
      (code, renderDecisionJson policy.policyVersion dec)

private partial def readStdinAll (acc : ByteArray) : IO ByteArray := do
  let stdin ← IO.getStdin
  let chunk ← stdin.read 4096
  if chunk.isEmpty then return acc else readStdinAll (acc ++ chunk)

end Cli

def main (args : List String) : IO UInt32 := do
  let (code, outJson) ← match args with
    | [] | ["-"] => do
      let bytes ← Cli.readStdinAll ByteArray.empty
      pure (Cli.evalGuardBytes bytes)
    | [path] => do
      let p : System.FilePath := path
      if (← p.pathExists) && !(← p.isDir) then
        let bytes ← IO.FS.readBinFile p
        pure (Cli.evalGuardBytes bytes)
      else
        pure (Cli.failClosedOutput "" s!"input file unavailable: {path}")
    | _ =>
      pure (Cli.failClosedOutput "" "unexpected CLI arguments")
  IO.println (Cli.canonicalJsonStr outJson)
  return code
