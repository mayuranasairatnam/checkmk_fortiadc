"""
Configure the FortiADC special agent.
"""
from cmk.rulesets.v1 import Title
from cmk.rulesets.v1.form_specs import DefaultValue, SingleChoice, SingleChoiceElement, DictElement, Dictionary, Password, migrate_to_password
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def parameter_form():
    """
    Configure the API token and TLS verification.

    Input:
        None.

    Output:
        Dictionary form for the FortiADC connection.

    """
    return Dictionary(elements={
        'token': DictElement(required=True, parameter_form=Password(
            title=Title('API token'), migrate=migrate_to_password)),
        "tls": DictElement(parameter_form=SingleChoice(
            title=Title("TLS certificate verification"),
            elements=[
                SingleChoiceElement(name="verify", title=Title("Verify certificate")),
                SingleChoiceElement(name="skip", title=Title("Skip certificate verification")),
            ],
            prefill=DefaultValue("verify"),
        )),
    })


rule_spec_fortiadc = SpecialAgent(
    name='fortiadc', title=Title('FortiADC'), topic=Topic.NETWORKING,
    parameter_form=parameter_form)
