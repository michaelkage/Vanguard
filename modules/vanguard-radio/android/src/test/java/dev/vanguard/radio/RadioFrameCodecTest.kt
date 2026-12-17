package dev.vanguard.radio

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class RadioFrameCodecTest {
  @Test
  fun roundTripsSmallAndMaximumFrames() {
    val frames = listOf(
      byteArrayOf(0, 1, -1),
      ByteArray(RadioFrameCodec.MAX_FRAME_BYTES) { (it % 251).toByte() }
    )
    frames.forEach { expected ->
      val bytes = ByteArrayOutputStream()
      RadioFrameCodec.writeFrame(DataOutputStream(bytes), expected)
      val actual = RadioFrameCodec.readFrame(DataInputStream(ByteArrayInputStream(bytes.toByteArray())))
      assertArrayEquals(expected, actual)
    }
  }

  @Test
  fun acceptsFragmentedStreamReads() {
    val expected = byteArrayOf(1, 2, 3, 4, 5)
    val bytes = ByteArrayOutputStream()
    RadioFrameCodec.writeFrame(DataOutputStream(bytes), expected)
    val fragmented = object : InputStream() {
      private val source = ByteArrayInputStream(bytes.toByteArray())
      override fun read(): Int = source.read()
      override fun read(target: ByteArray, offset: Int, length: Int): Int =
        source.read(target, offset, minOf(length, 1))
    }
    assertArrayEquals(expected, RadioFrameCodec.readFrame(DataInputStream(fragmented)))
  }

  @Test
  fun returnsNullOnlyForCleanEndOfStream() {
    assertNull(RadioFrameCodec.readFrame(DataInputStream(ByteArrayInputStream(byteArrayOf()))))
    assertThrows(EOFException::class.java) {
      RadioFrameCodec.readFrame(DataInputStream(ByteArrayInputStream(byteArrayOf(0, 0))))
    }
  }

  @Test
  fun rejectsZeroNegativeAndOversizedLengthsBeforePayloadRead() {
    listOf(0, -1, RadioFrameCodec.MAX_FRAME_BYTES + 1, Int.MAX_VALUE).forEach { length ->
      val header = ByteArrayOutputStream().also {
        DataOutputStream(it).writeInt(length)
      }.toByteArray()
      assertThrows(IOException::class.java) {
        RadioFrameCodec.readFrame(DataInputStream(ByteArrayInputStream(header)))
      }
    }
  }

  @Test
  fun rejectsTruncatedPayloadAndReadsConsecutiveFrames() {
    val truncated = byteArrayOf(0, 0, 0, 3, 9, 8)
    assertThrows(EOFException::class.java) {
      RadioFrameCodec.readFrame(DataInputStream(ByteArrayInputStream(truncated)))
    }

    val output = ByteArrayOutputStream()
    val stream = DataOutputStream(output)
    val first = byteArrayOf(1, 2)
    val second = byteArrayOf(3, 4, 5)
    RadioFrameCodec.writeFrame(stream, first)
    RadioFrameCodec.writeFrame(stream, second)
    val input = DataInputStream(ByteArrayInputStream(output.toByteArray()))
    assertArrayEquals(first, RadioFrameCodec.readFrame(input))
    assertArrayEquals(second, RadioFrameCodec.readFrame(input))
    assertNull(RadioFrameCodec.readFrame(input))
  }

  @Test
  fun writerRejectsEmptyAndOversizedFrames() {
    assertThrows(IllegalArgumentException::class.java) {
      RadioFrameCodec.writeFrame(DataOutputStream(ByteArrayOutputStream()), byteArrayOf())
    }
    assertThrows(IllegalArgumentException::class.java) {
      RadioFrameCodec.writeFrame(
        DataOutputStream(ByteArrayOutputStream()),
        ByteArray(RadioFrameCodec.MAX_FRAME_BYTES + 1)
      )
    }
  }
}
