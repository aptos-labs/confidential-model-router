package main

import (
	"encoding/base64"
	"encoding/json"

	"github.com/tinfoilsh/confidential-model-router/cachesalt"
)

// mediaIDDomainTag namespaces media id derivation. cachesalt.Sum hashes the
// tag unframed, so this tag and cachesalt.SaltDomainTag must not be a prefix
// of each other.
const mediaIDDomainTag = "tinfoil/media-id/v1"

// mediaIDRoots are the body fields that hold chat messages or Responses input
// items.
var mediaIDRoots = []string{"messages", "input"}

// scopeMediaIDs binds each media id in a request to its caller. vLLM takes
// the "uuid" of a content part as the key of its multimodal processor cache,
// which all callers share. A client must not choose that key, for the same
// reason that it must not choose cache_salt.
//
// Each uuid becomes a digest of the caller's cache identity, the caller's
// user_cache_secret and the client's value. One caller keeps a stable id.
// Two callers never get the same id. The uuid is removed when the caller has
// no identity.
//
// The rule covers the messages of "messages" and "input". In a message it
// covers each object that is a field value, and each object in a list that is
// a field value. vLLM reads content parts from "content", and it also parses
// "reasoning" as a part when that field is an object. The rule names no
// field, so it also covers a field that a later engine version parses as a
// part. It does not go deeper: the arguments of a tool call stay as they are.
//
// Call it one time for each request: a second call changes the ids again.
// Call it before applyCacheSalt, which removes user_cache_secret.
func scopeMediaIDs(body map[string]any, apiKey string) {
	identity := cacheSaltIdentity(apiKey)
	secret, _ := body["user_cache_secret"].(string)
	for _, root := range mediaIDRoots {
		scopeMessages(body[root], identity, secret)
	}
}

// scopeMessages takes a list of messages. A batch request holds a list of
// such lists, so a list entry can be a list again.
func scopeMessages(value any, identity, secret string) {
	entries, _ := value.([]any)
	for _, entry := range entries {
		switch entry := entry.(type) {
		case []any:
			scopeMessages(entry, identity, secret)
		case map[string]any:
			for _, field := range entry {
				switch field := field.(type) {
				case map[string]any:
					scopeMediaID(field, identity, secret)
				case []any:
					for _, part := range field {
						scopeMediaID(part, identity, secret)
					}
				}
			}
		}
	}
}

func scopeMediaID(part any, identity, secret string) {
	fields, ok := part.(map[string]any)
	if !ok {
		return
	}
	// vLLM reads a null uuid as "no uuid" and hashes the media instead.
	id, ok := fields["uuid"]
	if !ok || id == nil {
		return
	}
	value, isString := id.(string)
	if !isString {
		// vLLM turns any other JSON value into a string and uses it as
		// the key, so such a value is scoped too.
		encoded, err := json.Marshal(id)
		if err != nil {
			delete(fields, "uuid")
			return
		}
		value = string(encoded)
	}
	if identity == "" {
		delete(fields, "uuid")
		return
	}
	sum := cachesalt.Sum(mediaIDDomainTag, identity, secret, value)
	fields["uuid"] = base64.RawURLEncoding.EncodeToString(sum[:])
}
