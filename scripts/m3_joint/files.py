"""Exercise the normal ai-cloud file API in a disposable, offline user workspace."""

import base64
import os
import secrets
from contextlib import closing
from unittest.mock import patch

import docker

from app import docker_client
from app.models.container import Container
from app.routers import file as file_api
from app.services.files import FileOperations


async def verify(lab, login, uid):
    host = os.environ["M3_TEST_DOCKER"]
    assert host.startswith("unix:///")
    headers = {"Authorization": "Bearer " + login}
    profile = await lab.client.get("/api/v1/auth/me", headers=headers)
    assert profile.status_code == 200 and profile.json()["id"] == str(uid)
    owner = profile.json()["username"]
    assert owner.startswith("files") and owner in lab.people
    assert not await lab.cloud_db.fetchval("select count(*) from containers where user_id=$1", uid)

    label = "oiam-files-" + secrets.token_hex(10)
    # Docker's archive API and exec must see the same paths. Use a fresh directory
    # on this disposable container's writable layer, with no volumes or host binds.
    path = "/home/user/workspaces/" + label
    with closing(docker.DockerClient(base_url=host, timeout=12)) as engine:
        image = engine.images.get("user-env:latest")  # Local image only, never pull.
        assert not image.attrs["Config"].get("Volumes")
        container = engine.containers.create(
            image.id,
            name=label,
            labels={"oiam-m3": label, "oiam-m3-workspace": os.environ["M3_RUN_LABEL"]},
            network_mode="none",
            entrypoint=["/bin/sleep"],
            command=["90"],
            user="user",
            healthcheck={"test": ["NONE"]},
        )
        try:
            container.reload()
            assert container.labels.get("oiam-m3") == label
            assert (
                not container.attrs["Mounts"]
                and container.attrs["HostConfig"]["NetworkMode"] == "none"
            )
            container.start()
            assert container.exec_run(["mkdir", "-p", path], user="user").exit_code == 0
            # Start with a stopped row. The real status probe must see this container running.
            async with lab.factory() as db:
                db.add(Container(user_id=uid, container_id=container.id, minio_path=label))
                await db.commit()

            def operations(username, container_id):
                assert username == owner and container_id == container.id
                return FileOperations(username, container_id, docker_client=engine)

            # Inject only the test Docker connection. Status, file operations and auth stay real.
            with (
                patch.object(docker_client, "get_docker_client", lambda: engine),
                patch.object(file_api, "FileOperations", operations),
            ):
                api = "/api/v1/files/content"
                target = dict(workspace=label, path="roundtrip.bin")
                data = bytes(range(256)) + secrets.token_bytes(32)
                write = await lab.client.post(
                    api,
                    headers=headers,
                    json=dict(**target, content=base64.b64encode(data).decode("ascii")),
                )
                assert write.status_code == 200, write.status_code
                assert write.json()["size"] == len(data)
                read = await lab.client.get(api, headers=headers, params=target)
                assert read.status_code == 200 and read.content == data
        finally:
            try:
                await lab.cloud_db.execute(
                    "delete from containers where user_id=$1 and container_id=$2", uid, container.id
                )
            finally:
                container.reload()
                if container.labels.get("oiam-m3") == label:
                    container.remove(force=True)
    print("\nM3 | PASS isolated user-env file POST/GET 200, binary content identical", flush=True)
