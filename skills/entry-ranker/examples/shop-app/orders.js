function Orders(db) {
    const coll = db.collection("orders");

    this.requireLoginMiddleware = (req, res, next) => {
        if (req.session.userId) return next();
        return res.redirect("/login");
    };

    this.home = (req, res) => {
        return res.render("home", {});
    };

    this.quote = (req, res) => {
        const total = eval(req.body.qty + "*" + req.body.price);
        return res.send("total " + total);
    };

    this.showOrder = (req, res, next) => {
        lookup(req.params.orderId, (err, order) => res.render("order", order));
    };

    this.placeOrder = (req, res) => {
        const { item, qty } = req.body;
        coll.insertOne({ item, qty }, () => res.redirect("/orders"));
    };

    const lookup = (orderId, cb) => {
        coll.find({ $where: "this.id == " + orderId }).toArray(cb);
    };
}

module.exports = Orders;
