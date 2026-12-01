package main

import (
	"encoding/base64"
	"encoding/json"

	"github.com/tinfoilsh/confidential-model-router/cachesalt"
)

// Domain tags of the media id derivation. cachesalt.Sum hashes a tag
// unframed, so no tag here or in cachesalt may be a prefix of another.
const (
	mediaScopeDomainTag = "tinfoil/media-scope/v1"
	mediaIDDomainTag    = "tinfoil/media-id/v1"
)

// mediaIDRoots are the body fields that hold chat messages or Responses input
// items.
var mediaIDRoots = []string{"messages", "input"}

// toolArgumentsField holds the arguments of a tool call. They are the
// client's data, and the engine does not parse them as content parts.
const toolArgumentsField = "arguments"

// scopeMediaIDs binds the media ids in the messages of a request to the
// caller. vLLM takes the "uuid" of a content part as the key of its
// multimodal processor cache, which all callers share. A client must not
// choose that key, for the same reason that it must not choose cache_salt.
//
// Each uuid becomes a digest of the caller's cache identity, the caller's
// user_cache_secret and the client's value. One caller keeps a stable id.
// Two callers with different identities get different ids. The uuid is
// removed when the caller has no identity.
//
// The rule covers every object at any depth under "messages" and "input",
// with one exception: it does not enter a field named "arguments". It names
// no other field and no depth, because the engine reads content parts from
// more places than "content": for example from "reasoning", from the output
// of a tool, and from a "text" field that holds a list. Other request types
// that carry content parts outside these two fields are not covered.
//
// The cost of a rule with no list: a "uuid" key that is not a media id
// changes too, for example in tool data that is an object outside
// "arguments", or a schema property with that name inside a message. The
// exception was checked against one engine version (vLLM 266e88c0), which
// reads "arguments" in tool call code only. Check it again for a new engine.
//
// The identity and the secret are hashed one time for a request, so the work
// does not grow with their length for each uuid.
//
// Call it one time for each request: a second call changes the ids again.
// Call it before applyCacheSalt, which removes user_cache_secret.
func scopeMediaIDs(body map[string]any, apiKey string) {
	scope := ""
	if identity := cacheSaltIdentity(apiKey); identity != "" {
		secret, _ := body["user_cache_secret"].(string)
		sum := cachesalt.Sum(mediaScopeDomainTag, identity, secret)
		scope = string(sum[:])
	}
	for _, root := range mediaIDRoots {
		scopeMediaTree(body[root], scope)
	}
}

// scopeMediaTree walks lists and objects. The JSON decoder bounds the depth.
func scopeMediaTree(value any, scope string) {
	switch value := value.(type) {
	case []any:
		for _, entry := range value {
			scopeMediaTree(entry, scope)
		}
	case map[string]any:
		scopeMediaID(value, scope)
		for name, field := range value {
			if name != toolArgumentsField {
				scopeMediaTree(field, scope)
			}
		}
	}
}

func scopeMediaID(fields map[string]any, scope string) {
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
	if scope == "" {
		delete(fields, "uuid")
		return
	}
	sum := cachesalt.Sum(mediaIDDomainTag, scope, value)
	fields["uuid"] = base64.RawURLEncoding.EncodeToString(sum[:])
}
