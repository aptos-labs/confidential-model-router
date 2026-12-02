package main

// vllmInternalFields are vLLM request fields for the serving deployment, not
// for API clients. kv_transfer_params and ec_transfer_params steer disaggregated
// cache transfer, vllm_xargs carries arbitrary engine arguments, and session_id
// labels the engine's KV-cache events. mm_processor_kwargs and media_io_kwargs
// set how the engine loads and preprocesses media: the deployment sets them,
// and a request runs with the deployment's values. On the chat, completions
// and Responses routes, vLLM reads these two only at the top level of a
// request. The router strips all six fields from each JSON body that it parses
// and forwards. The realtime upgrade, the audio routes other than speech, the
// file conversion and the video route forward their body without parsing it.
// Body request_id remains client-controlled for compatibility: existing public
// invoices use the request id. Any change to request-ID ownership needs a
// compatible invoice migration first, and this value must not become a
// usage-admission identifier without one.
var vllmInternalFields = []string{
	"kv_transfer_params",
	"ec_transfer_params",
	"vllm_xargs",
	"session_id",
	"mm_processor_kwargs",
	"media_io_kwargs",
}

func stripVLLMInternalFields(body map[string]any) {
	for _, field := range vllmInternalFields {
		delete(body, field)
	}
}
