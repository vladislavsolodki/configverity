package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	// DocumentLimit bounds the total document bytes before decoding.
	DocumentLimit = 1 << 20
	// DepthLimit bounds nesting in accepted documents.
	DepthLimit = 32
	// CollectionMax bounds the entries in a single array or object.
	CollectionMax = 4096
	// StringMax bounds the byte length of a decoded string.
	StringMax = 16384
)

// errInvalid exposes one bounded parse error without reflecting input text.
var errInvalid = errors.New("invalid or oversized document")

// rawType identifies fields whose typed interpretation is deferred to domain validation.
var rawType = reflect.TypeFor[json.RawMessage]()

// ReadFile reads bounded evidence from a regular file and rejects a symbolic link at the input path.
func ReadFile(path string) (content []byte, failure error) {
	expected, err := os.Lstat(path)
	if err != nil || !expected.Mode().IsRegular() {
		return nil, errors.New("input is not a readable regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("input could not be opened")
	}
	defer func() {
		if err := file.Close(); err != nil && failure == nil {
			content, failure = nil, errInvalid
		}
	}()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(expected, actual) || actual.Size() > DocumentLimit {
		return nil, errInvalid
	}
	data, err := io.ReadAll(io.LimitReader(file, DocumentLimit+1))
	if err != nil || len(data) > DocumentLimit {
		return nil, errInvalid
	}
	return data, nil
}

// Load decodes a bounded document file into the expected kind. Only authored contracts
// and trusted runners accept YAML, selected by file extension.
func Load[T any](path, kind string) (T, error) {
	var out T
	data, err := ReadFile(path)
	if err != nil {
		return out, err
	}
	if (kind == "contract" || kind == "trustedRunner") && (strings.EqualFold(filepath.Ext(path), ".yaml") ||
		strings.EqualFold(filepath.Ext(path), ".yml")) {
		data, err = yamlAsJSON(data)
		if err != nil {
			return out, err
		}
	}
	return Decode[T](data, kind)
}

// Decode checks JSON syntax, kind, schema version, and fields before decoding into T.
// Callers still validate domain constraints before relying on the result.
func Decode[T any](data []byte, kind string) (T, error) {
	var out T
	value, err := Parse(data)
	if err != nil {
		return out, err
	}
	fields, ok := value.(map[string]any)
	if !ok || fields["kind"] != kind || fields["schemaVersion"] != json.Number("1") {
		return out, errors.New("unsupported document kind or schema version")
	}
	if !validFields(fields, reflect.TypeFor[T]()) {
		return out, errors.New("unsupported document fields")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&out) != nil {
		return out, errInvalid
	}
	return out, nil
}

// Parse reads one bounded JSON value, preserving number tokens and rejecting trailing input,
// duplicate keys, and invalid Unicode.
func Parse(data []byte) (any, error) {
	if len(data) > DocumentLimit || !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return nil, errInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := parseValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errInvalid
	}
	return value, nil
}

// parseValue checks depth before descending and keeps number tokens exact for later validation.
func parseValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > DepthLimit {
		return nil, errInvalid
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, errInvalid
	}
	switch token {
	case json.Delim('{'):
		return parseObject(decoder, depth)
	case json.Delim('['):
		return parseArray(decoder, depth)
	default:
		if text, ok := token.(string); ok && len(text) > StringMax {
			return nil, errInvalid
		}
		return token, nil
	}
}

// parseObject rejects repeated keys before a later value could override identity or authorization.
func parseObject(decoder *json.Decoder, depth int) (any, error) {
	object := map[string]any{}
	for decoder.More() {
		token, err := decoder.Token()
		key, keyOK := token.(string)
		if err != nil || !keyOK || len(key) > StringMax || len(object) >= CollectionMax {
			return nil, errInvalid
		}
		if _, exists := object[key]; exists {
			return nil, errors.New("duplicate object key")
		}
		value, err := parseValue(decoder, depth+1)
		if err != nil {
			return nil, err
		}
		object[key] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, errInvalid
	}
	return object, nil
}

// parseArray limits the collection length while retaining the input element order.
func parseArray(decoder *json.Decoder, depth int) (any, error) {
	array := make([]any, 0)
	for decoder.More() {
		if len(array) >= CollectionMax {
			return nil, errInvalid
		}
		value, err := parseValue(decoder, depth+1)
		if err != nil {
			return nil, err
		}
		array = append(array, value)
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
		return nil, errInvalid
	}
	return array, nil
}

// validUnicodeEscapes rejects unpaired surrogates that the standard decoder would replace.
func validUnicodeEscapes(data []byte) bool {
	for index := 0; index < len(data); index++ {
		if data[index] != '\\' || index+1 == len(data) {
			continue
		}
		index++
		if data[index] != 'u' || index+4 >= len(data) {
			continue
		}
		end, valid := unicodeEscape(data, index)
		if !valid {
			return false
		}
		index = end
	}
	return true
}

// unicodeEscape validates a Unicode escape and any required surrogate partner before normal decoding.
func unicodeEscape(data []byte, index int) (int, bool) {
	first, err := strconv.ParseUint(string(data[index+1:index+5]), 16, 16)
	if err != nil {
		return 0, false
	}
	index += 4
	if first < 0xd800 || first > 0xdfff {
		return index, true
	}
	if first >= 0xdc00 || index+6 >= len(data) || data[index+1] != '\\' || data[index+2] != 'u' {
		return 0, false
	}
	second, err := strconv.ParseUint(string(data[index+3:index+7]), 16, 16)
	return index + 6, err == nil && second >= 0xdc00 && second <= 0xdfff
}

// validFields checks the parsed JSON shape before typed decoding can coerce or omit evidence.
func validFields(value any, types reflect.Type) bool {
	if types == rawType {
		return true
	}
	if value == nil {
		switch types.Kind() {
		case reflect.Pointer, reflect.Map, reflect.Slice:
			return true
		default:
			return false
		}
	}
	if types.Kind() == reflect.Pointer {
		return validFields(value, types.Elem())
	}
	switch typed := value.(type) {
	case map[string]any:
		return validObject(typed, types)
	case []any:
		return validCollection(typed, types)
	default:
		return true
	}
}

// validObject distinguishes declared struct fields from map entries with a homogeneous value type.
func validObject(value map[string]any, types reflect.Type) bool {
	switch types.Kind() {
	case reflect.Map:
		for _, element := range value {
			if !validFields(element, types.Elem()) {
				return false
			}
		}
		return true
	case reflect.Struct:
		return validStructFields(value, types)
	default:
		return false
	}
}

// validStructFields checks exact names and required members against the protocol model's JSON declarations.
func validStructFields(value map[string]any, types reflect.Type) bool {
	fields := make(map[string]documentField)
	jsonFields(types, fields)
	for name, definition := range fields {
		if _, present := value[name]; !present && definition.required {
			return false
		}
	}
	for key, element := range value {
		expected, exists := fields[key]
		if !exists || !validFields(element, expected.value) {
			return false
		}
	}
	return true
}

// validCollection validates each array element against the declared element type.
func validCollection(value []any, types reflect.Type) bool {
	switch types.Kind() {
	case reflect.Slice, reflect.Array:
		return !slices.ContainsFunc(value, func(element any) bool { return !validFields(element, types.Elem()) })
	default:
		return false
	}
}

// documentField carries the JSON field type and the presence requirement inferred from its declaration.
type documentField struct {
	value    reflect.Type
	required bool
}

// jsonFields expands embedded declarations so a document header is validated with its payload.
func jsonFields(types reflect.Type, fields map[string]documentField) {
	for index := 0; index < types.NumField(); index++ {
		field := types.Field(index)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.Anonymous && name == "" {
			jsonFields(field.Type, fields)
		} else if name != "-" && name != "" {
			fields[name] = documentField{value: field.Type, required: options != "omitempty" && !OptionalAuthoredField(types, name)}
		}
	}
}

// OptionalAuthoredField identifies declaration fields that may be omitted in a contract.
// The schema generator and the decoder share this exception.
func OptionalAuthoredField(model reflect.Type, name string) bool {
	return model == reflect.TypeFor[Contract]() && (name == "observations" || name == "rules")
}

// yamlAsJSON projects the supported YAML subset into the same validated representation as JSON.
func yamlAsJSON(data []byte) ([]byte, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if !utf8.Valid(data) || decoder.Decode(&document) != nil || len(document.Content) != 1 {
		return nil, errInvalid
	}
	var extra yaml.Node
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return nil, errInvalid
	}
	object, err := yamlValue(document.Content[0], 0)
	if err != nil {
		return nil, err
	}
	return json.Marshal(object)
}

// yamlValue admits only supported node kinds and bounds recursion before projecting to JSON.
func yamlValue(node *yaml.Node, depth int) (any, error) {
	if depth > DepthLimit || node.Anchor != "" || node.Kind == yaml.AliasNode ||
		len(node.Value) > StringMax || len(node.Content) > 2*CollectionMax {
		return nil, errInvalid
	}
	switch node.Kind {
	case yaml.MappingNode:
		return yamlObject(node, depth)
	case yaml.SequenceNode:
		return yamlCollection(node, depth)
	case yaml.ScalarNode:
		return yamlScalar(node)
	default:
		return nil, errors.New("unsupported YAML node or scalar")
	}
}

// yamlObject requires a unique string key for each entry, preserving the JSON field contract.
func yamlObject(node *yaml.Node, depth int) (map[string]any, error) {
	if node.ShortTag() != "!!map" || len(node.Content)%2 != 0 || len(node.Content)/2 > CollectionMax {
		return nil, errInvalid
	}
	object := make(map[string]any)
	for index := 0; index < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || key.Anchor != "" {
			return nil, errInvalid
		}
		if _, duplicate := object[key.Value]; duplicate {
			return nil, errors.New("duplicate object key")
		}
		element, err := yamlValue(value, depth+1)
		if err != nil {
			return nil, err
		}
		object[key.Value] = element
	}
	return object, nil
}

// yamlCollection converts a bounded sequence in declaration order.
func yamlCollection(node *yaml.Node, depth int) ([]any, error) {
	if node.ShortTag() != "!!seq" || len(node.Content) > CollectionMax {
		return nil, errInvalid
	}
	array := make([]any, 0, len(node.Content))
	for _, value := range node.Content {
		element, err := yamlValue(value, depth+1)
		if err != nil {
			return nil, err
		}
		array = append(array, element)
	}
	return array, nil
}

// yamlScalar admits the scalar representations shared with JSON authoring.
func yamlScalar(node *yaml.Node) (any, error) {
	switch node.ShortTag() {
	case "!!str":
		return node.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		if node.Value == "true" || node.Value == "false" {
			return node.Value == "true", nil
		}
	case "!!int":
		if number, err := strconv.ParseInt(node.Value, 10, 64); err == nil && strconv.FormatInt(number, 10) == node.Value {
			return json.Number(node.Value), nil
		}
	}
	return nil, errors.New("unsupported YAML node or scalar")
}

// Digest returns the SHA-256 identity of canonical UTF-8 JSON. Objects sort by UTF-16
// code unit and arrays retain order. The digest does not authenticate the producer.
func Digest(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", errInvalid
	}
	parsed, err := Parse(data)
	if err != nil {
		return "", err
	}
	var buffer bytes.Buffer
	if err := canonical(&buffer, parsed); err != nil {
		return "", err
	}
	hash := sha256.Sum256(buffer.Bytes())
	return "sha256:" + hex.EncodeToString(hash[:]), nil
}

// canonical writes the cross-language digest representation and rejects unsupported numeric encodings.
func canonical(buffer *bytes.Buffer, value any) error {
	switch typed := value.(type) {
	case nil:
		buffer.WriteString("null")
	case bool:
		buffer.WriteString(strconv.FormatBool(typed))
	case string:
		canonicalString(buffer, typed)
	case json.Number:
		v, err := typed.Int64()
		if err != nil || v <= -(1<<53) || v >= 1<<53 {
			return errors.New("canonical JSON numbers must be safe integers")
		}
		buffer.WriteString(strconv.FormatInt(v, 10))
	case []any:
		buffer.WriteByte('[')
		for index, element := range typed {
			if index > 0 {
				buffer.WriteByte(',')
			}
			if err := canonical(buffer, element); err != nil {
				return err
			}
		}
		buffer.WriteByte(']')
	case map[string]any:
		return canonicalObject(buffer, typed)
	default:
		return errInvalid
	}
	return nil
}

// canonicalObject orders keys by UTF-16 code unit rather than Go's UTF-8 byte order.
func canonicalObject(buffer *bytes.Buffer, typed map[string]any) error {
	keys := make([]string, 0, len(typed))
	for key := range typed {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(left, right string) int {
		return slices.Compare(utf16.Encode([]rune(left)), utf16.Encode([]rune(right)))
	})
	buffer.WriteByte('{')
	for index, key := range keys {
		if index > 0 {
			buffer.WriteByte(',')
		}
		canonicalString(buffer, key)
		buffer.WriteByte(':')
		if err := canonical(buffer, typed[key]); err != nil {
			return err
		}
	}
	buffer.WriteByte('}')
	return nil
}

// canonicalString uses only the protocol's JSON escapes so incidental encoder settings cannot change the digest.
func canonicalString(buffer *bytes.Buffer, value string) {
	buffer.WriteByte('"')
	for _, character := range value {
		switch character {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			escaped := map[rune]string{'"': `\"`, '\\': `\\`, '\b': `\b`, '\f': `\f`, '\n': `\n`, '\r': `\r`, '\t': `\t`}
			buffer.WriteString(escaped[character])
		default:
			if character < 0x20 {
				fmt.Fprintf(buffer, "\\u%04x", character)
			} else {
				buffer.WriteRune(character)
			}
		}
	}
	buffer.WriteByte('"')
}

// Write serializes a protocol document to standard output or exclusively publishes it to a new file.
func Write(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(data)+1 > DocumentLimit {
		return errInvalid
	}
	if path == "-" {
		_, err := os.Stdout.Write(append(data, '\n'))
		return err
	}
	return WriteBytes(path, append(data, '\n'))
}

// WriteBytes publishes staged bytes to a new destination without overwriting existing evidence.
func WriteBytes(path string, data []byte) (failure error) {
	stage, err := os.CreateTemp(filepath.Dir(path), ".configverity-*")
	if err != nil {
		return errors.New("output staging failed")
	}
	defer func() {
		if err := os.Remove(stage.Name()); err != nil {
			failure = errors.Join(failure, errors.New("output staging cleanup failed"))
		}
	}()
	_, writeErr := stage.Write(data)
	syncErr := stage.Sync()
	closeErr := stage.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || os.Link(stage.Name(), path) != nil {
		return errors.New("output could not be committed exclusively")
	}
	return nil
}
