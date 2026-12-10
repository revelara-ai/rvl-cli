from wombat.ledger import ledger_tally


def test_ledger_tally():
    assert ledger_tally(3) == 21
