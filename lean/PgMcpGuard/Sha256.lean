/-
  PgMcpGuard.Sha256
  Pure core Lean 4 FIPS 180-4 SHA-256 over byte lists, ByteArrays, and UTF-8 strings.
  Kernel-reducible (zero axioms, zero external dependencies, zero sorry).
-/

namespace PgMcpGuard

private def shaK : List UInt32 := [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

private def shaRotr (x n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

def hexDigitLower (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

private def u32HexLower (x : UInt32) : String :=
  String.ofList ([0, 1, 2, 3, 4, 5, 6, 7].map fun i =>
    hexDigitLower (((x >>> UInt32.ofNat ((7 - i) * 4)) &&& 0xF).toNat))

private def shaLoadW : List UInt8 → List UInt32
  | b0 :: b1 :: b2 :: b3 :: rest =>
    ((b0.toUInt32 <<< 24) ||| (b1.toUInt32 <<< 16) ||| (b2.toUInt32 <<< 8) ||| b3.toUInt32) ::
      shaLoadW rest
  | _ => []

private def shaExpand : Nat → List UInt32 → List UInt32
  | 0, revW => revW.reverse
  | i + 1, revW =>
    let w15 := revW[14]?.getD 0
    let w2 := revW[1]?.getD 0
    let w16 := revW[15]?.getD 0
    let w7 := revW[6]?.getD 0
    let s0 := shaRotr w15 7 ^^^ shaRotr w15 18 ^^^ (w15 >>> 3)
    let s1 := shaRotr w2 17 ^^^ shaRotr w2 19 ^^^ (w2 >>> 10)
    shaExpand i ((w16 + s0 + w7 + s1) :: revW)

private def shaRounds :
    List UInt32 → List UInt32 → UInt32 → UInt32 → UInt32 → UInt32 →
    UInt32 → UInt32 → UInt32 → UInt32 →
    (UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32)
  | [], _, a, b, c, d, e, f, g, hh => (a, b, c, d, e, f, g, hh)
  | _, [], a, b, c, d, e, f, g, hh => (a, b, c, d, e, f, g, hh)
  | k :: ks, w :: ws, a, b, c, d, e, f, g, hh =>
    let s1 := shaRotr e 6 ^^^ shaRotr e 11 ^^^ shaRotr e 25
    let ch := (e &&& f) ^^^ ((~~~e) &&& g)
    let t1 := hh + s1 + ch + k + w
    let s0 := shaRotr a 2 ^^^ shaRotr a 13 ^^^ shaRotr a 22
    let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
    let t2 := s0 + maj
    shaRounds ks ws (t1 + t2) a b c (d + t1) e f g

private def shaBlocks :
    Nat → List UInt8 → UInt32 → UInt32 → UInt32 → UInt32 →
    UInt32 → UInt32 → UInt32 → UInt32 → String
  | 0, _, h0, h1, h2, h3, h4, h5, h6, h7 =>
    u32HexLower h0 ++ u32HexLower h1 ++ u32HexLower h2 ++ u32HexLower h3 ++
    u32HexLower h4 ++ u32HexLower h5 ++ u32HexLower h6 ++ u32HexLower h7
  | n + 1, blocks, h0, h1, h2, h3, h4, h5, h6, h7 =>
    if blocks.isEmpty then
      u32HexLower h0 ++ u32HexLower h1 ++ u32HexLower h2 ++ u32HexLower h3 ++
      u32HexLower h4 ++ u32HexLower h5 ++ u32HexLower h6 ++ u32HexLower h7
    else
      let w := shaExpand 48 (shaLoadW (blocks.take 64)).reverse
      let (a, b, c, d, e, f, g, hh) := shaRounds shaK w h0 h1 h2 h3 h4 h5 h6 h7
      shaBlocks n (blocks.drop 64)
        (h0 + a) (h1 + b) (h2 + c) (h3 + d) (h4 + e) (h5 + f) (h6 + g) (h7 + hh)

def sha256Bytes (bs : List UInt8) : String :=
  let bits := UInt64.ofNat (bs.length * 8)
  let rem := (bs.length + 1) % 64
  let zeros := if rem <= 56 then 56 - rem else 120 - rem
  let lenBytes := ([0, 1, 2, 3, 4, 5, 6, 7] : List Nat).map fun i =>
    (bits >>> UInt64.ofNat ((7 - i) * 8)).toUInt8
  let padded := bs ++ [0x80] ++ List.replicate zeros 0x00 ++ lenBytes
  shaBlocks (padded.length / 64 + 1) padded
    0x6a09e667 0xbb67ae85 0x3c6ef372 0xa54ff53a
    0x510e527f 0x9b05688c 0x1f83d9ab 0x5be0cd19

def sha256ByteArray (ba : ByteArray) : String :=
  sha256Bytes ba.toList

def sha256Str (s : String) : String :=
  sha256Bytes s.toUTF8.toList

end PgMcpGuard
