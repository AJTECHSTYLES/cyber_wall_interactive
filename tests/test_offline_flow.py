import unittest
from graph.cases import add_case,candidates,open_cases
from review.decision import TABLES,decision
from risk.scanner import scan
from verify.recruiter import compare


class OfflineFlow(unittest.TestCase):
    def test_messages(self):
        cases = [
            ("pay ₹500 registration fee",True),("Like videos to earn commission",True),
            ("Guaranteed daily profits",True),("send OTP",True),("Digital arrest warrant",True),
            ("Parcel needs a redelivery fee",True),("Lottery winner pay today",True),
            ("Sweetheart please send money",True),("Seller requests advance payment",True),
            ("Download this helper.apk",True),("OTP ayakku",True),("ഒടിപി അയക്കൂ",True),
            ("ओटीपी भेजो",True),("Interview at the office on Friday morning",False),
            ("Never share your OTP",False),("Do not send your password",False),
        ]
        for text,expected in cases:
            for lead in ("","Message received: ","Yesterday I received: ","Forwarded message: "):
                with self.subTest(text=lead+text):
                    self.assertEqual(bool(scan(lead+text)["flags"]),expected)

    def test_unknown(self):
        self.assertEqual(scan("example.org")["verdict"],"Unsure")

    def test_recruiter(self):
        self.assertIn("differ",compare("jobs@other.example","employer.example"))

    def test_review_lifecycle(self):
        db=open_cases(":memory:")
        db.executescript(TABLES)
        for i in range(3):
            add_case(db,f"pay helper@upi fee {i}","upi","helper@upi",f"source{i}",True)
        token=candidates(db)[0][1]
        self.assertEqual(decision(db,"one",token,"approve"),1)
        self.assertEqual(decision(db,"one",token,"approve"),1)
        self.assertEqual(decision(db,"two",token,"approve"),2)
        self.assertEqual(decision(db,"one",token,"appeal"),0)
        with self.assertRaises(ValueError):decision(db,"two",token,"approve")
        db.close()
