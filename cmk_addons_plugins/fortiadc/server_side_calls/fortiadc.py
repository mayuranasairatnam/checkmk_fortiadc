"""
Build FortiADC special-agent commands with Checkmk secret references.
"""
from cmk.server_side_calls.v1 import Secret, SpecialAgentCommand, SpecialAgentConfig, noop_parser


def commands(params, host_config):
    """
    Build a FortiADC command from the special-agent rule and host address.

    Input:
        params: FortiADC rule parameters, including TLS verification and the API token reference.
        host_config: Checkmk host configuration.

    Output:
        Yields the command arguments for the FortiADC special agent.

    """
    token = params.get('token')
    if not isinstance(token, Secret):
        raise TypeError('Expected a Checkmk Secret for the API token')
    address = host_config.primary_ip_config.address or host_config.name
    args = ['--address', address, '--token-id', token]
    if params.get('tls', 'verify') == 'skip':
        args.append('--no-cert-check')
    yield SpecialAgentCommand(command_arguments=args)


special_agent_fortiadc = SpecialAgentConfig(name='fortiadc', parameter_parser=noop_parser, commands_function=commands)
