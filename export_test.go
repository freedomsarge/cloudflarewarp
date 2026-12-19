package cloudflarewarp

// SetCFAPI points the plugin at another API URL and returns a function that
// restores the previous one.
func SetCFAPI(url string) func() {
	old := cfAPI
	cfAPI = url
	return func() { cfAPI = old }
}
