from pathlib import Path
import re
import yaml


# Terminal colors
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"


# Severity levels
ERROR = "error"
WARNING = "warning"


# Status
DOCUMENTED = "documented"
REVIEW = "review"


# Finding types: Operations
MISSING_OPERATION_DOCS = "missing_operation_docs"
DUPLICATE_OPERATION_DOCS = "duplicate_operation_docs"
UNEXPECTED_DOC_OPERATION = "unexpected_doc_operation"
MISSING_OPERATION_DESCRIPTION = "missing_operation_description"


# Finding types: Parameters
UNDOCUMENTED_PARAMETER = "undocumented_parameter"
MISSING_PARAMETER_DESCRIPTION = "missing_parameter_description"
PARAMETER_REQUIREDNESS_CONFLICT = "parameter_requiredness_conflict"
PARAMETER_TYPE_CONFLICT = "parameter_type_conflict"
PARAMETER_LOCATION_CONFLICT = "parameter_location_conflict"


# Finding types: Request bodies
UNDOCUMENTED_REQUEST_BODY = "undocumented_request_body"
MISSING_REQUEST_BODY_DESCRIPTION = "missing_request_body_description"
REQUEST_BODY_REQUIREDNESS_CONFLICT = "request_body_requiredness_conflict"
REQUEST_BODY_TYPE_CONFLICT = "request_body_type_conflict"


# Finding types: Responses
UNDOCUMENTED_RESPONSE = "undocumented_response"
MISSING_RESPONSE_DESCRIPTION = "missing_response_description"
UNDOCUMENTED_ERROR_RESPONSE = "undocumented_error_response"
SPEC_DOCS_CONFLICT = "spec_docs_conflict"


# Finding types: Examples
MISSING_EXAMPLE = "missing_example"
INVALID_EXAMPLE = "invalid_example"
EXAMPLE_SCHEMA_CONFLICT = "example_schema_conflict"


# Finding types: Security
UNDOCUMENTED_SECURITY = "undocumented_security"
SECURITY_CONFLICT = "security_conflict"


# Finding types: Deprecation
UNDOCUMENTED_DEPRECATION = "undocumented_deprecation"
DEPRECATION_CONFLICT = "deprecation_conflict"


HTTP_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "options",
    "head"
}


def load_openapi_operations(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        spec = yaml.safe_load(file)

    operations = []

    for path, path_data in spec.get("paths", {}).items():
        path_parameters = path_data.get("parameters", [])

        for method, operation_data in path_data.items():
            if method.lower() not in HTTP_METHODS:
                continue

            parameters = []

            combined_parameters = (
                path_parameters
                + operation_data.get("parameters", [])
            )

            for parameter in combined_parameters:
                parameters.append({
                    "name": parameter.get("name"),
                    "in": parameter.get("in"),
                    "required": parameter.get("required", False),
                    "type": parameter.get(
                        "schema",
                        {}
                    ).get("type")
                })

            responses = []

            for status_code, response_data in (
                operation_data.get("responses", {}).items()
            ):
                responses.append({
                    "status_code": str(status_code),
                    "description": (
                        response_data.get("description")
                        if isinstance(response_data, dict)
                        else None
                    )
                })

            operations.append({
                "method": method.upper(),
                "path": path,
                "parameters": parameters,
                "responses": responses,
                "request_body": operation_data.get(
                    "requestBody"
                ),
                "deprecated": operation_data.get(
                    "deprecated",
                    False
                ),
                "security": operation_data.get(
                    "security",
                    spec.get("security")
                )
            })

    return operations


def load_documentation(file_path):
    return Path(file_path).read_text(
        encoding="utf-8"
    )


def split_markdown_sections(documentation):
    return re.split(
        r"(?m)^##\s+",
        documentation
    )


def contains_exact_path(section, path):
    escaped_path = re.escape(path)

    pattern = (
        rf"(?<![A-Za-z0-9_{{}}/-])"
        rf"{escaped_path}"
        rf"(?![A-Za-z0-9_{{}}/-])"
    )

    return re.search(
        pattern,
        section,
        re.IGNORECASE
    ) is not None


def contains_http_method(section, method):
    pattern = rf"\b{re.escape(method)}\b"

    return re.search(
        pattern,
        section,
        re.IGNORECASE
    ) is not None


def find_operation_sections(operation, sections):
    matches = []

    for section in sections:
        method_found = contains_http_method(
            section,
            operation["method"]
        )

        path_found = contains_exact_path(
            section,
            operation["path"]
        )

        if method_found and path_found:
            matches.append(section)

    return matches


def parameter_entry(section, parameter_name):
    name = re.escape(parameter_name)

    patterns = [
        (
            rf"(?im)^\s*[-*]\s+"
            rf"`?{name}`?"
            rf"\s*(?:[-–—:]\s*(.*))?$"
        ),
        (
            rf"(?im)^\s*\|\s*"
            rf"`?{name}`?"
            rf"\s*\|\s*(.*?)\|"
        )
    ]

    for pattern in patterns:
        match = re.search(
            pattern,
            section
        )

        if match:
            description = (
                match.group(1) or ""
            ).strip()

            return True, description

    return False, ""


def response_statuses_in_section(section):
    return set(
        re.findall(
            r"\b[1-5]\d{2}\b",
            section
        )
    )


def request_body_is_documented(section):
    markers = [
        "request body",
        "request payload",
        "json body",
        "body parameters"
    ]

    section_lower = section.lower()

    return any(
        marker in section_lower
        for marker in markers
    )


def add_finding(
    results,
    operation_name,
    severity,
    finding_type,
    reason
):
    results.append({
        "operation": operation_name,
        "status": REVIEW,
        "severity": severity,
        "finding_type": finding_type,
        "reason": reason
    })


def analyze_operations(
    operations,
    documentation
):
    results = []

    sections = split_markdown_sections(
        documentation
    )

    for operation in operations:
        method = operation["method"]
        path = operation["path"]

        operation_name = (
            f"{method} {path}"
        )

        matching_sections = (
            find_operation_sections(
                operation,
                sections
            )
        )

        # Operation documentation
        if not matching_sections:
            add_finding(
                results,
                operation_name,
                WARNING,
                MISSING_OPERATION_DOCS,
                (
                    f"{method} and {path} were not "
                    "found together in the same "
                    "documentation section."
                )
            )

            # If the entire operation is absent,
            # don't report every child item as
            # missing too.
            continue

        if len(matching_sections) > 1:
            add_finding(
                results,
                operation_name,
                WARNING,
                DUPLICATE_OPERATION_DOCS,
                (
                    f"{operation_name} appears in "
                    "more than one documentation "
                    "section."
                )
            )

        matching_section = (
            matching_sections[0]
        )

        results.append({
            "operation": operation_name,
            "status": DOCUMENTED,
            "severity": None,
            "finding_type": None,
            "reason": (
                "HTTP method and endpoint path "
                "were found in the same "
                "documentation section."
            )
        })

        # Parameter documentation
        for parameter in operation["parameters"]:

            # For now, only required parameters
            # generate findings.
            if not parameter["required"]:
                continue

            parameter_name = (
                parameter["name"]
            )

            found, description = (
                parameter_entry(
                    matching_section,
                    parameter_name
                )
            )

            if not found:
                add_finding(
                    results,
                    operation_name,
                    WARNING,
                    UNDOCUMENTED_PARAMETER,
                    (
                        f'Required {parameter["in"]} '
                        f'parameter "{parameter_name}" '
                        "is not documented as a "
                        "parameter."
                    )
                )

            elif not description:
                add_finding(
                    results,
                    operation_name,
                    WARNING,
                    MISSING_PARAMETER_DESCRIPTION,
                    (
                        f'Parameter "{parameter_name}" '
                        "is documented but does not "
                        "include a description."
                    )
                )

        # Request body documentation
        if (
            operation["request_body"]
            and not request_body_is_documented(
                matching_section
            )
        ):
            add_finding(
                results,
                operation_name,
                WARNING,
                UNDOCUMENTED_REQUEST_BODY,
                (
                    "The specification defines a "
                    "request body, but no request-body "
                    "documentation was found in the "
                    "operation section."
                )
            )

        # Response documentation
        spec_statuses = {
            response["status_code"]
            for response
            in operation["responses"]
            if response["status_code"].isdigit()
        }

        doc_statuses = (
            response_statuses_in_section(
                matching_section
            )
        )

        # Responses in the spec but missing
        # from the documentation.
        missing_statuses = (
            spec_statuses - doc_statuses
        )

        for status_code in sorted(
            missing_statuses
        ):
            add_finding(
                results,
                operation_name,
                WARNING,
                UNDOCUMENTED_RESPONSE,
                (
                    f"Response status {status_code} "
                    "is defined in the specification "
                    "but was not found in the "
                    "documentation."
                )
            )

        # Responses claimed by the documentation
        # but not defined for the operation.
        unexpected_statuses = (
            doc_statuses - spec_statuses
        )

        for status_code in sorted(
            unexpected_statuses
        ):
            add_finding(
                results,
                operation_name,
                ERROR,
                SPEC_DOCS_CONFLICT,
                (
                    "The documentation describes "
                    f"response status {status_code}, "
                    "but that status is not defined "
                    "for this operation in the "
                    "specification."
                )
            )

        # Deprecation documentation
        section_lower = (
            matching_section.lower()
        )

        docs_mark_deprecated = (
            "deprecated" in section_lower
        )

        if (
            operation["deprecated"]
            and not docs_mark_deprecated
        ):
            add_finding(
                results,
                operation_name,
                WARNING,
                UNDOCUMENTED_DEPRECATION,
                (
                    "The operation is marked "
                    "deprecated in the specification, "
                    "but the documentation does not "
                    "mention deprecation."
                )
            )

        if (
            not operation["deprecated"]
            and docs_mark_deprecated
        ):
            add_finding(
                results,
                operation_name,
                ERROR,
                DEPRECATION_CONFLICT,
                (
                    "The documentation marks this "
                    "operation as deprecated, but "
                    "the specification does not."
                )
            )

    return results


def main():
    operations = load_openapi_operations(
        "openapi.yaml"
    )

    documentation = load_documentation(
        "docs/api.md"
    )

    results = analyze_operations(
        operations,
        documentation
    )

    documented_operations = {
        result["operation"]
        for result in results
        if result["status"] == DOCUMENTED
    }

    warning_count = sum(
        1
        for result in results
        if result["severity"] == WARNING
    )

    error_count = sum(
        1
        for result in results
        if result["severity"] == ERROR
    )

    # Summary
    print("DocGap Analysis")
    print()

    print(
        f"{len(operations)} "
        "API operations found"
    )

    print(
        f"{len(documented_operations)} "
        "documented"
    )

    if warning_count > 0:
        print(
            f"{YELLOW}"
            f"{warning_count} warning(s)"
            f"{RESET}"
        )
    else:
        print(
            f"{warning_count} warning(s)"
        )

    if error_count > 0:
        print(
            f"{RED}"
            f"{error_count} error(s)"
            f"{RESET}"
        )
    else:
        print(
            f"{error_count} error(s)"
        )

    print()

    # Only print findings that
    # need attention.
    for result in results:
        if result["status"] != REVIEW:
            continue

        print(result["operation"])

        if result["severity"] == ERROR:
            print(
                "Severity: "
                f"{RED}"
                f"{result['severity']}"
                f"{RESET}"
            )
        else:
            print(
                "Severity: "
                f"{YELLOW}"
                f"{result['severity']}"
                f"{RESET}"
            )

        print(
            "Finding type: "
            f"{result['finding_type']}"
        )

        print(
            "Reason: "
            f"{result['reason']}"
        )

        print()


if __name__ == "__main__":
    main()