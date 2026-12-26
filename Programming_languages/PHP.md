# Gotchas

### parse_url() -> file_get_contents() to LFI/LFR

- parse_url() has a strange behaviour when [parsing urls](https://blog.theo.com.tw/Research/PHP-The-issue-between-parse-url-and-real-path/)

- If backslashes are passed instead forward ones in the scheme part, srange behaviour araises.

```php
<?php
$url1  = "http://localhost:1234/../../../../etc/passwd";
$url2  = "http:\\localhost/../../../../../etc/passwd";

var_dump(parse_url($url1));
var_dump(parse_url($url2));
?>
//
//array(4) {
//  ["scheme"]=>
//  string(4) "http"
//  ["host"]=>
//  string(9) "localhost"
//  ["port"]=>
//  int(1234)
//  ["path"]=>
//  string(23) "/../../../../etc/passwd"
//}
//array(2) {
//  ["scheme"]=>
//  string(4) "http"
//  ["path"]=>
//  string(36) "\localhost/../../../../../etc/passwd"
//}
```

- hostname disappeard meaning if this is passed to file_get_contents(), a local file is read.

- Similar behaviours also [could be exploited](https://deltaclock.gitbook.io/ctf-writeups/securinets-ctf-quals-2021-mixed#arbitrary-file-read)

### in_array()

- [in_array](https://www.php.net/manual/en/function.in-array.php) function searches if the first parameter exists in the array(second parameter).
- But there is a third boolean parameter that makes the comparison strict which defaults to **false**
- Here `file['name']` set to `5shell.php` passes the check and leads to arbitary file write.  

```php
public function __construct($file) {
    $this->file = $file;
    $this->whitelist = range(1, 24);
}
public function __destruct() {
    if (in_array($this->file['name'], $this->whitelist)) {
        move_uploaded_file(
            $this->file['tmp_name'],
            self::UPLOAD_DIRECTORY . $this->file['name']
        );
    }
}
```


### filter_var($input, FILTER_VALIDATE_URL)

- [fitler_var](https://www.php.net/manual/en/function.filter-var.php) is used to apply filters and sanitization to variables that come from user input.

- The above example is used with a FILTER_VALIDATE_URL filter to validate the next_slide url parameter is a valid url, based on [RFC 2396](https://datatracker.ietf.org/doc/html/rfc2396)
- Then injected to the rendered index.html by twig.


```php

class Template {
    private $twig;

    public function __construct() {
        $indexTemplate = '<img ' .
            'src="https://loremflickr.com/320/240">' .
            '<a href="{{link|escape}}">Next slide »</a>';

        // Default twig setup, simulate loading
        // index.html file from disk
        $loader = new Twig\Loader\ArrayLoader([
            'index.html' => $indexTemplate
        ]);
        $this->twig = new Twig\Environment($loader);
    }

    public function getNexSlideUrl() {
        $nextSlide = $_GET['nextSlide'];
        return filter_var($nextSlide, FILTER_VALIDATE_URL);
    }

    public function render() {
        echo $this->twig->render(
            'index.html',
            ['link' => $this->getNexSlideUrl()]
        );
    }
}

(new Template())->render();
```

- a javascript uri must be followed by a `://` in order to pass the validation of filter_var
- Injecting a new line will avoid the rest of js code to be comented out and get executed.

```php
<?php
echo filter_var('javascript:x%0aalert()', FILTER_VALIDATE_URL);
?>
// 
```

```php
<?php
echo filter_var('javascript://x%0aalert()', FILTER_VALIDATE_URL);
?>
//javascript://x%0aalert()
```


### new $userinputConstructor($userdata)

- A developer can create objects dynamically using user input , both as data passed as input to these constructors , as well as the Object constructors themselves.


```php
$controllerName = $_GET['c'];
$data = $_GET['d'];

if (class_exists($controllerName)) {
    $controller = new $controllerName($data['t'], $data['v']);
    $controller->render();
} else {
    echo 'There is no page with this name';
}
```

- This can lead to all kinds of exploit primitives , depending on available classes in the executing context.

- One useful class is the builtin `SimpleXMLElement`, introducing potential [XXE exploits](https://www.sonarsource.com/blog/shopware-php-object-instantiation-to-blind-xxe/)


### if (!strpos($var,$data)) for sanitization

- [strpos](https://www.php.net/strpos) returns the position of a substring in a string.

- Sometimes falsely used for checks of input string in an if statement.

- But if the first characters of user input contains  the substring, strpos returns a zero, typecasted to `false`.

- in the above XXE is possible by providing `user=<"><injected-tag%20property="`


```php
class Login {
    public function __construct($user, $pass) {
        $this->loginViaXml($user, $pass);
    }

    public function loginViaXml($user, $pass) {
        if (
            (!strpos($user, '<') || !strpos($user, '>')) &&
            (!strpos($pass, '<') || !strpos($pass, '>'))
        ) {
            $format = '<?xml version="1.0"?>' .
                      '<user v="%s"/><pass v="%s"/>';
            $xml = sprintf($format, $user, $pass);
            $xmlElement = new SimpleXMLElement($xml);
            // Perform the actual login.
            $this->login($xmlElement);
        }
    }
}
```

- Fixed :

```php
if (
    strpos($user,'<') === false && strpos($user,'>') === false
){

}
```

# preg_replace("/[^a-z.-_]/", "", $token);

- It is obvious that the intended usage of this regex is to delete every character that is not lowercase letter, dots , hyphens and underscores from the token.

- but for some reason the developer though that the first hyphen creates a range but the second one does not .

- so the range from . (46) to underscore (95) remains in the token.


# preg_match() - string limit

- preg_match is sometimes used as a filter in web apps.

- User input is checked against an array of blacklisted words and if found , the function returns 1, else is 0.

- However, there is another posibillity that preg_match returns a `false` value if it fails while executing.(because fof an error) 

- As per the [docs](), when the pcre.backtrack_limit or pcre.recursion_limit is reached, which happens when a long string is provided , the function returns Boolean false.

- Also the `u` modifier at the end of the regex requires valid utf-8 characters.

- A loose comparison might lead to bugs

```php
function is_lfi_safe(string $path): bool
{
    if(preg_match('/(\.\.\/)+/u', $path ))
    { 
        return false;
    }
    return true;
}
```

# preg_match - uncaught new lines

- Bugs can also be found in regular expressions testing for simple characters.

- The bug lies in the way the regex delimits the start with a `^`.

```php
$ str_input ="nnnnnnn
aaaaaa";
echo preg_match("/^.*a/",$myinput);
//0  
echo preg_match("/^.*a.*$/",$myinput); 
//0
```




# ldap_bind

- php uses standard lib methods like [ldap_bind](https://www.php.net/manual/en/function.ldap-bind.php) to connect and manage ldap connections

- ldap_bind accepts second and a third parameter as username and password respectively, where they default to null.

- If the attacker can bypass the creation of the vars passed to this function, he might bypass authentication with a null session

```php
<?php
if ($ld)
    if(isset($_POST['username'])){
        $user = "uid=".$_POST['username']."ou=people,dc=pentesterlab,dc=com";
    }
    $lb = ldap_bind($ld , $user, $_POST["password"])
?>
```

- Could be bypassed if no url variables are set in the POST request.

