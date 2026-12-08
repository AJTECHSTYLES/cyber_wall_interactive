import json
import os
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from graph.cases import open_cases
from review.service import setup
from review.decision import enroll
from run_local import Handler


class CaseworkHTTP(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        dbpath=str(Path(self.temp.name)/"test.db")
        self.env=patch.dict(os.environ,SCAM_SHIELD_DB=dbpath)
        self.env.start()
        self.addCleanup(self.env.stop)
        with closing(open_cases(dbpath)) as db, db:
            setup(db)
            for name in ("alpha","beta"):
                enroll(db,name,"temporary-secret", "admin" if name=="alpha" else "analyst")
        self.server=HTTPServer(("127.0.0.1",0),Handler)
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url="http://127.0.0.1:"+str(self.server.server_port)

    def post(self,path,data):
        req=Request(self.url+path,json.dumps(data).encode(),headers={"Content-Type":"application/json"})
        with urlopen(req) as response:return json.load(response)

    def analyst(self,action,user="alpha",**data):
        return self.post("/review",dict(user=user,password="temporary-secret",action=action,**data))

    def test_lifecycle(self):
        with urlopen(self.url) as page:self.assertIn(b'Contribute a report',page.read())
        for path in ("/analyst","/report","/casework.css"):
            with urlopen(self.url+path) as page:self.assertEqual(page.status,200)
        for n in range(3):
            code=self.analyst("invite",source=f"verified-{n}")["invite"]
            body=dict(message=f"Pay registration fee to helper@upi for task {n}",kind="upi",indicator="helper@upi",invite=code,consent=True)
            self.assertIn("receipt",self.post("/report",body))
            with self.assertRaises(HTTPError):self.post("/report",body)
        token=self.analyst("queue")["campaigns"][0]["token"]
        self.analyst("approve",token=token)
        with self.assertRaises(HTTPError):self.analyst("export",token=token)
        self.analyst("approve","beta",token=token)
        self.assertEqual(self.analyst("export",token=token)["alert"]["votes"],2)
        self.analyst("appeal",token=token)
        with self.assertRaises(HTTPError):self.analyst("export",token=token)
        with self.assertRaises(HTTPError):self.analyst("resolve","beta",token=token)
        self.analyst("resolve",token=token)

    def test_snapshot(self):
        path=Path(self.temp.name)/"observations.csv"
        path.write_text("kind,value,licence,source,observation,expires\nupi,helper@upi,fixture,test,example observation,2099-01-01T00:00:00+00:00\n")
        with patch.dict(os.environ,SCAM_SHIELD_FEED=str(path)):
            row=self.post("/scan",{"message":"helper@upi"})["verification"]["matches"][0]
            self.assertEqual(row["source"],"test")

    def test_invalid(self):
        with self.assertRaises(HTTPError):self.post("/review",dict(action="queue",user="alpha",password="wrong"))
        with self.assertRaises(HTTPError):self.post("/report",dict(consent=False))
