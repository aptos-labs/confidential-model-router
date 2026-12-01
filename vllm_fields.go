package main

// vllmInternalFields are vLLM request fields for the serving deployment, not
// for API clients. kv_transfer_params and ec_transfer_params steer disaggregated
// cache transfer, vllm_xargs carries arbitrary engine arguments, and session_id
// selects sticky engine sessions. mm_processor_kwargs and media_io_kwargs set
// how the engine loads and preprocesses media: the deployment sets them, and a
// request runs with the deployment's values. The router strips all of them
// from every JSON body it forwards. vLLM reads each of them only as a
// top-level field of a request. Body request_id remains client-controlled for
// compatibility: vLLM echoes it through X-Request-Id, which existing public
// invoices use. Any change to request-ID ownership needs a compatible invoice
// migration first, and this value must not become a usage-admission
// identifier without one.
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
