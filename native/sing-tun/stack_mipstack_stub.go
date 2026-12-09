package tun

func NewMipstack(options StackOptions) (Stack, error) {
	if options.IncludeAllNetworks {
		return nil, ErrIncludeAllNetworks
	}
	return NewSystem(options)
}
