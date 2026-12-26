# Workload plan checks

Run `make check` for negative and positive fixtures. In a trusted job use Bash with pipefail and feed `tofu show -json saved.tfplan | python3 check.py prod`. Use the trusted target environment, never a value supplied by the plan. Keep plans private because they can contain plaintext credentials. Pin this checker outside the application checkout.

The initial rules flag deletes and replacements, privileged resource families, selected cost drivers, missing required tags on supported resources, and unsafe database changes. Review findings through a separately controlled process. Other resource types and indirect costs are not covered. Passing these checks never authorizes apply. Enforce final permissions with IAM and AWS Organizations.
