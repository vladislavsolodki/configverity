package io.github.vladislavsolodki.configverity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifies the parser and canonical serialization at cross-language trust boundaries. */
class StrictJsonTest {
    /** Isolates real file reads and symbolic-link checks. */
    @TempDir
    Path directory;

    /** Rejects ambiguous documents before any capture authorization is evaluated. */
    @ParameterizedTest
    @ValueSource(strings = {"", "[]", "true", "{}{}", "{\"value\":}", "{\"value\":1.5}", "{\"value\":9007199254740992}",
            "{\"value\":-9007199254740992}", "{\"value\":\"\\udc00\"}", "{\"a\":true,\"a\":false}"})
    void rejectsMalformedDocuments(String input) throws IOException {
        assertRejected(input);
    }

    /** Exercises byte, text, count, and nesting limits on valid JSON shapes. */
    @Test
    void boundsBytesStringsAndContainers() throws IOException {
        assertRejected(" ".repeat((1 << 20) + 1));
        assertRejected("{\"value\":\"" + "a".repeat(16385) + "\"}");
        assertRejected("{\"value\":" + "[".repeat(32) + "null" + "]".repeat(32) + "}");
        assertRejected("{\"value\":[" + String.join(",", java.util.Collections.nCopies(4097, "0")) + "]}");
        assertRejected(IntStream.range(0, 4097).mapToObj(index -> "\"key" + index + "\":0")
                .collect(Collectors.joining(",", "{", "}")));
    }

    /** Inputs must be regular files containing valid UTF-8 bytes. */
    @Test
    void rejectsDirectoriesSymlinksAndInvalidUtf8() throws IOException {
        Path payload = directory.resolve("payload.json");
        Path link = directory.resolve("link.json");
        Files.writeString(payload, "{}");
        Files.createSymbolicLink(link, payload);
        for (Path invalid : List.of(directory, link, directory.resolve("missing.json"))) {
            assertThatThrownBy(() -> StrictJson.read(invalid)).isInstanceOf(IOException.class);
        }
        Files.write(payload, new byte[] {(byte) 0xc3, (byte) 0x28});
        assertThatThrownBy(() -> StrictJson.read(payload)).isInstanceOf(IOException.class);
    }

    /** Independently hashes a known canonical representation to catch ordering and escaping drift. */
    @Test
    void canonicalizesEscapesNullBooleansAndSortedKeys() throws Exception {
        String escaped = "\\\"\\\\\\b\\f\\n\\r\\t\\u0001";
        String canonical = "{\"a\":[null,true,false,0,-1,\"" + escaped + "\",\"😀\"],\"z\":{}}";
        Path payload = directory.resolve("payload.json");
        Files.writeString(payload, "{ \"z\" : {}, \"a\" : [null,true,false,0,-1,\"" + escaped + "\",\"😀\"] }");
        var parsed = StrictJson.read(payload);
        var hash = MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8));
        assertThat(StrictJson.digest(parsed)).isEqualTo("sha256:" + HexFormat.of().formatHex(hash));
        for (String invalidField : List.of("absent", "a", "z")) {
            assertThatThrownBy(() -> StrictJson.string(parsed, invalidField)).isInstanceOf(IOException.class);
        }
        Files.writeString(payload, "{\"value\":1}");
        var numericPayload = StrictJson.read(payload);
        assertThatThrownBy(() -> StrictJson.string(numericPayload, "value")).isInstanceOf(IOException.class);
    }

    /** Writes a fixture and requires the strict reader to reject it with an I/O failure. */
    private void assertRejected(String input) throws IOException {
        Path payload = directory.resolve("payload.json");
        Files.writeString(payload, input);
        assertThatThrownBy(() -> StrictJson.read(payload)).isInstanceOf(IOException.class);
    }
}
