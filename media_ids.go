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

// mediaPartLists maps a body field that holds messages to the message fields
// that hold content parts: chat messages, then Responses input items, whose
// parts are message content or tool output.
var mediaPartLists = map[string][]string{
	"messages": {"content"},
	"input":    {"content", "output"},
}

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
// Call it one time for each request: a second call changes the ids again.
// Call it before applyCacheSalt, which removes user_cache_secret.
func scopeMediaIDs(body map[string]any, apiKey string) {
	identity := cacheSaltIdentity(apiKey)
	secret, _ := body["user_cache_secret"].(string)
	for list, fields := range mediaPartLists {
		messages, _ := body[list].([]any)
		for _, entry := range messages {
			message, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range fields {
				parts, _ := message[field].([]any)
				for _, part := range parts {
					scopeMediaID(part, identity, secret)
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
