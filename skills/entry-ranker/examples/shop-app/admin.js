const express = require("express");
const { exec } = require("child_process");
const router = express.Router();
const isAdmin = (req, res, next) => (req.session.admin ? next() : res.sendStatus(403));

router.post("/backup", isAdmin, (req, res) => {
    exec("tar czf /tmp/backup.tgz " + req.body.dir, () => res.send("ok"));
});

module.exports = router;
