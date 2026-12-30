package dev.vanguard.identity

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VanguardRustLibraryLoadTest {
  @Test
  fun packagedRustCAbiLibraryLoadsOnDeviceAbi() {
    VanguardRustLibrary.ensureLoaded()
  }
}
