package m5

// Adding an adapter requires a frozen profile and both peers' support.
// Never infer access from the service name, a prefix, or an OAuth scope.
func Supported(profile, scope string) bool {
	switch profile {
	case "knowledge-read-1":
		return scope == "knowledge:list" || scope == "knowledge:search"
	case "yaji-read-1":
		return scope == "yaji:read"
	}
	return false
}
