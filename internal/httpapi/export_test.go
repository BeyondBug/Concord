package httpapi

// CommandKind exposes parseCommand to the external test package.
func CommandKind(text string) string {
	cmd, ok := parseCommand(text)
	switch {
	case !ok:
		return "ignored"
	case cmd.approve:
		return "approved"
	default:
		return "rejected"
	}
}
