package io.github.vladislavsolodki.configverity;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Set;

/** Applies the shared protocol's strict document limits and canonical SHA-256 representation. */
final class StrictJson {
    /** Maximum byte length of a capture input before decoding. */
    private static final int MAX_BYTES = 1 << 20;

    /** The codec retains no per-document state. */
    private StrictJson() {}

    /**
     * Reads one bounded UTF-8 JSON object and closes the input stream. Symbolic links at the input
     * path, duplicate keys, and trailing data are rejected.
     * @param path regular file containing the capture document
     * @return the decoded root object
     * @throws IOException if the file or document is invalid or unreadable
     */
    static JsonObject read(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("capture input is not a regular file");
        }
        byte[] data;
        try (var stream = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            data = stream.readNBytes(MAX_BYTES + 1);
        }
        if (data.length > MAX_BYTES) {
            throw new IOException("JSON document exceeds the capture limit");
        }
        var text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
        try (var json = new JsonReader(new StringReader(text))) {
            json.setStrictness(Strictness.STRICT);
            JsonElement value = value(json, 0);
            if (!value.isJsonObject() || json.peek() != JsonToken.END_DOCUMENT) {
                throw new IOException("invalid capture document");
            }
            return value.getAsJsonObject();
        } catch (IllegalStateException | IllegalArgumentException failure) {
            throw new IOException("invalid capture document");
        }
    }

    /**
     * Decodes a value while enforcing the protocol's nesting limit before descending.
     * @param reader caller-owned reader positioned at the value
     * @param depth current nesting depth
     * @return value read from the current token and its descendants
     * @throws IOException if tokenization or protocol validation fails
     */
    private static JsonElement value(JsonReader reader, int depth) throws IOException {
        if (depth > 32) {
            throw new IOException("JSON nesting exceeds the capture limit");
        }
        return switch (reader.peek()) {
            case BEGIN_OBJECT -> object(reader, depth);
            case BEGIN_ARRAY -> array(reader, depth);
            case STRING -> new JsonPrimitive(text(reader.nextString()));
            case BOOLEAN -> new JsonPrimitive(reader.nextBoolean());
            case NUMBER -> new JsonPrimitive(exactInteger(reader.nextString()));
            case NULL -> {
                reader.nextNull();
                yield JsonNull.INSTANCE;
            }
            default -> throw new IOException("invalid capture JSON token");
        };
    }

    /**
     * Accepts only protocol-safe integer tokens so the Go and Java digests agree.
     * @param input raw JSON number token
     * @return exactly represented integer
     * @throws IOException if the token is fractional, noncanonical or out of range
     */
    private static long exactInteger(String input) throws IOException {
        if (!input.matches("-?(0|[1-9]\\d{0,15})")) {
            throw new IOException("invalid capture JSON number");
        }
        long value = Long.parseLong(input);
        if (value <= -(1L << 53) || value >= (1L << 53)) {
            throw new IOException("capture JSON number out of range");
        }
        return value;
    }

    /**
     * Rejects repeated names before Gson could overwrite the earlier member.
     * @param reader caller-owned reader positioned at the opening object
     * @param depth current nesting depth
     * @return object after consuming its closing token
     * @throws IOException if a member is invalid, repeated or exceeds its limit
     */
    private static JsonObject object(JsonReader reader, int depth) throws IOException {
        var result = new JsonObject();
        reader.beginObject();
        while (reader.hasNext()) {
            var name = text(reader.nextName());
            if (result.has(name) || result.size() >= 4096) {
                throw new IOException("duplicate key or oversized capture object");
            }
            result.add(name, value(reader, depth + 1));
        }
        reader.endObject();
        return result;
    }

    /**
     * Reads a bounded array without reordering its elements.
     * @param reader caller-owned reader positioned at the opening array
     * @param depth current nesting depth
     * @return array after consuming its closing token
     * @throws IOException if an element is invalid or the array exceeds its limit
     */
    private static JsonArray array(JsonReader reader, int depth) throws IOException {
        var result = new JsonArray();
        reader.beginArray();
        while (reader.hasNext()) {
            if (result.size() >= 4096) {
                throw new IOException("oversized capture array");
            }
            result.add(value(reader, depth + 1));
        }
        reader.endArray();
        return result;
    }

    /**
     * Validates protocol string length and paired UTF-16 surrogates without altering the text.
     * @param value decoded or application-supplied string
     * @return the supplied valid string
     * @throws IOException if the text cannot be represented in the protocol
     */
    static String text(String value) throws IOException {
        if (value.getBytes(StandardCharsets.UTF_8).length > 16384) {
            throw new IOException("oversized capture string");
        }
        if (value.codePoints().anyMatch(code -> code >= Character.MIN_SURROGATE && code <= Character.MAX_SURROGATE)) {
            throw new IOException("malformed capture Unicode");
        }
        return value;
    }

    /**
     * Requires an exact field set for a versioned capture object.
     * @param object object to validate
     * @param names required field names
     * @throws IOException if a field is missing or unexpected
     */
    static void fields(JsonObject object, String... names) throws IOException {
        if (!object.keySet().equals(Set.of(names))) {
            throw new IOException("unexpected capture document fields");
        }
    }

    /**
     * Reads a required JSON string without coercing other JSON types.
     * @param object containing the required field
     * @param name exact JSON field name
     * @return validated string value
     * @throws IOException if the field is absent, has another type or contains invalid text
     */
    static String string(JsonObject object, String name) throws IOException {
        var element = object.get(name);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) {
            throw new IOException("capture document requires a string field");
        }
        return element.getAsString();
    }

    /**
     * Computes the protocol digest from canonical UTF-8 JSON.
     * @param element validated JSON value containing only supported protocol values
     * @return lowercase hexadecimal SHA-256 digest prefixed by {@code sha256:}
     */
    static String digest(JsonElement element) {
        var canonical = new StringBuilder();
        append(canonical, element);
        try {
            byte[] data = canonical.toString().getBytes(StandardCharsets.UTF_8);
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /**
     * Canonicalizes object keys by UTF-16 code-unit order and retains the order of arrays.
     * @param destination caller-owned buffer to append to
     * @param element validated protocol value
     */
    private static void append(StringBuilder destination, JsonElement element) {
        if (element.isJsonObject()) {
            destination.append('{');
            boolean first = true;
            for (String key : element.getAsJsonObject().keySet().stream().sorted().toList()) {
                if (!first) {
                    destination.append(',');
                }
                first = false;
                string(destination, key);
                destination.append(':');
                append(destination, element.getAsJsonObject().get(key));
            }
            destination.append('}');
        } else if (element.isJsonArray()) {
            destination.append('[');
            var values = element.getAsJsonArray();
            for (int i = 0; i < values.size(); i++) {
                if (i > 0) {
                    destination.append(',');
                }
                append(destination, values.get(i));
            }
            destination.append(']');
        } else if (element.isJsonPrimitive() && element.getAsJsonPrimitive().isString()) {
            string(destination, element.getAsString());
        } else {
            destination.append(element);
        }
    }

    /**
     * Appends a string with the escapes used by the shared canonical digest.
     * @param builder caller-owned buffer to append to
     * @param value validated text to quote and escape
     */
    private static void string(StringBuilder builder, String value) {
        builder.append('"');
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            switch (character) {
                case '"' -> builder.append("\\\"");
                case '\\' -> builder.append("\\\\");
                case '\b' -> builder.append("\\b");
                case '\f' -> builder.append("\\f");
                case '\n' -> builder.append("\\n");
                case '\r' -> builder.append("\\r");
                case '\t' -> builder.append("\\t");
                default -> {
                    if (character < 0x20) {
                        builder.append(String.format("\\u%04x", (int) character));
                    } else {
                        builder.append(character);
                    }
                }
            }
        }
        builder.append('"');
    }
}
