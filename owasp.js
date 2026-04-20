//1. This code returned user data from the URL without checking if it was an autherized user making the request this new version checks the user-
#   making the request is authorized.
app.get('/profile/:userId', function(req, res){
    const isOwner = req.user.id === req.params.userId;
    const isAdmin = req.user.role === "administrator";

    if (!isOwner && !isAdmin) {
        return res.status(403).send("Invalid User");
    }
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});

// 2. This code is requesting user data without verifying authorization. The solution for this code snippet is to just simply require a login.
@app.route('/account')
@login_required
def get_account():
    user = db.query(User).filter_by(id=current_user.id).first()
    return jsonify(user.to_dict())

// 3. This code snippet is using MD5 which is not considered good for really secure password hashing nor was that its intended use.
//   It was meant more for general passwords and authentication of digital signatures. https://www.okta.com/identity-101/md5/
//   Other algorithms such as BCrypt should be used and salting added. Solution- create a class that handdles password hashing
//   doing just that.

import org.mindrot.jbcrypt.BCrypt;

public class PasswordHash{
    public static String hashPassword(String password) {
        return BCrypt.hashpw(password, BCrypt.gensalt(12));
    }

    public static boolean checkPassword(String password, String hashedPassword) {
        return BCrypt.checkpw(password, hashedPassword);
    }
}

// 4. In this code SHA-1 is not considered safe for password hashing as well and no salted added. The solution is to create a programs that uses
//    a more secure algorithm such as bcrypt and add salt

import bcrypt

def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

def check_password(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed)

// 5. This code issue have an injection vulnerability. It concatenates user input in the the sql query direct giving the attacker the ability to 
//    inject code. The solution is to turn the user input into data rather than keep it as a string input.

String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = ?";
PreparedStatement stmt = connection.prepareStatement(query);
stmt.setString(1, username);
ResultSet rs = stmt.executeQuery();

// 6. This code snippet has an injection vulnerability, MongoDB queries are objects this gives the hacker the ability to inject via object sending.
//    The solution is to force the user to send a string and not an object.

app.get('/user', (req, res) => {
    const username = String(req.query.username); // force string

    db.collection('users').findOne({ username: username }, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});

// 7. This code features lack of authentication and password security. No authentication so anyone can reset the password and is not protected.
//    A solution to this is to add a flask-login decorator to check user authentication before running. Also, hashing the password using bcrypt.

import bcrypt
from flask_login import login_required, current_user

@app.route('/reset-password', methods=['POST'])
@login_required
def reset_password():
    new_password = request.form['new_password']
    hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())

    current_user.password = hashed.decode()
    db.session.commit()

    return 'Password Updated'

// 8. This code features an integrity vulnerability. It trusts this external sources loading script. Subresource integrity will make sure
//    the file was not altered using precomputated hashes and the crossorigin will be set to anonymous so the browser will fetch
//    the script without sending creditials.

<script 
  src="https://cdn.example.com/lib.js"
  integrity="sha384-abc123..."
  crossorigin="anonymous">
</script>

// 9. This code allows the user to control the URL that the server requests the solution is to create measures using the requests library to check
//    weather it is a trusted domain and to make the request safely.

import requests
from urllib.parse import urlparse
url = input("URL: ")
host = urlparse(url).hostname

if host == "example.com":
    print(requests.get(url, timeout=3).text)
else:
    print("Invalid URL")

// 10. This code features a lack of authentication and password mishandling, the password is stored in plain text. Solution, implement hashing using
//     bcrypt

import org.mindrot.jbcrypt.BCrypt;

if (BCrypt.checkpw(inputPassword, user.getPassword())) {
}