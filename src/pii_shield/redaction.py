from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

ANONYMIZER = AnonymizerEngine()

def redact_text(text: str, findings):
    """Replace every detected entity with a typed placeholder."""
    operators = {}
    entity_types = {item.entity_type for item in findings}
    for entity in entity_types:
        operators[entity] = OperatorConfig("replace", {"new_value": f"[REDACTED_{entity}]"})
    return ANONYMIZER.anonymize(
        text=text,
        analyzer_results=findings,
        operators=operators,
    ).text
