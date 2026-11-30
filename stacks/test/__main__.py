from __future__ import annotations

import pulumi
from outputs import TestStackOutput

from infra_lib import InfraContext, export_stack_data


def build_test_stack() -> TestStackOutput:
    """Construit et exporte les outputs de la stack de validation `test`."""
    ctx = InfraContext.from_pulumi()
    config = pulumi.Config()
    message = config.get("message") or f"hello-document-ia-{ctx.env}"

    # -------------------------------------------------------------------------
    # Exemple de ressource Scaleway (à décommenter dès réception des droits DINUM)
    # -------------------------------------------------------------------------
    # import pulumiverse_scaleway as scaleway
    #
    # test_bucket = scaleway.object.Bucket(
    #     ctx.resource_name("test-bucket"),
    #     name=ctx.resource_name("test-bucket"),
    #     project_id=ctx.require_project_id(),
    #     region=ctx.region,
    #     tags=ctx.tags_as_dict(),
    #     opts=ctx.protect_options(),
    # )

    output: TestStackOutput = {
        "env": ctx.env,
        "stack_name": ctx.stack_name,
        "region": ctx.region,
        "sample_resource_name": ctx.resource_name("sample"),
        "tags": ctx.default_tags(),
        "message": message,
    }
    export_stack_data(output)
    return output


if __name__ == "__main__":
    build_test_stack()
