package dev.vanguard.identity

/**
 * Loads the Rust C ABI shared library packaged for the current Android ABI.
 *
 * This deliberately exposes no native cryptographic operations yet. The JNI
 * adapter and typed session facade are separate integration steps.
 */
internal object VanguardRustLibrary {
  @Volatile
  private var loaded = false

  fun ensureLoaded() {
    if (loaded) return
    synchronized(this) {
      if (loaded) return
      System.loadLibrary("vanguard_ffi")
      loaded = true
    }
  }
}
