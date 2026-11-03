import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from data_types import Note

notes: list[dict] = []

app = FastAPI()

@app.exception_handler(RequestValidationError)
def validation_handler(request, exc: RequestValidationError):
    for err in exc.errors():
        if "path" in err.get("loc", []):
            return JSONResponse(
                status_code=404,
                content={"detail": "Note not found for given ID"},
            )

    return JSONResponse(status_code=400, content={"detail": jsonable_encoder(exc.errors())})

def check_content_type(content_type: str = Header(default=None)):
    if content_type is None or not content_type.startswith("application/json"):
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")


@app.get("/")
def root():
    return {"message": "Hello World"}


@app.get("/echo")
def echo(msg: str):
    return {"msg": msg}


@app.post(
    "/notes",
    status_code=201,
    dependencies=[Depends(check_content_type)]
)
def create_note(note: Note):
    new_id = len(notes) + 1
    notes.append({"id": new_id, "text": note.text})
    return {"id": new_id}


@app.get("/notes/{note_id}")
def read_note(note_id: int):
    for n in notes:
        if n["id"] == note_id:
            return {"id": n["id"], "text": n["text"]}
    raise HTTPException(status_code=404, detail="Note not found for given ID")


@app.delete("/notes/{note_id}", status_code=204)
def delete_note(note_id: int):
    for n in notes:
        if n["id"] == note_id:
            notes.remove(n)
            return
    raise HTTPException(status_code=404, detail="Note not found for given ID")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)

# netsec{1m_4_t34p0t_418_bc6c5e7d}