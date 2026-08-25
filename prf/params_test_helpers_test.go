package prf

func loadEmbeddedParamsForTest(path string) (*Params, error) {
	params, _, err := LoadEmbeddedParams(embeddedProfileIDForTest(path))
	return params, err
}

func embeddedProfileIDForTest(path string) EmbeddedProfileID {
	switch path {
	case "prf_params_tag10.json":
		return EmbeddedProfileTag10
	case "prf_params_tag13.json":
		return EmbeddedProfileTag13
	default:
		return EmbeddedProfileID(path)
	}
}
