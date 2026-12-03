import pytest

from app import create_app


@pytest.fixture
def client():
    return create_app().test_client()


def test_layer1(client):
    r = client.get("/nope")
    assert r.status_code == 404
    assert b"does not exist" in r.data


def test_layer2_scanner(client):
    r = client.get("/.env")
    assert r.status_code == 404
    assert b"Nothing to see" in r.data


def test_layer3_repeat(client):
    for i in range(10):
        client.get(f"/x{i}")
    r = client.get("/another")
    assert b"Too many" in r.data
