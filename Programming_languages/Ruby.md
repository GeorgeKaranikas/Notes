# Ruby on Rails


## Params hash

- Query string is decoded in a ruby [hash](https://ruby-doc.org/core-2.5.8/Hash.html) called `params`
- The `params` hash also contains POST parameters from html forms (Content-Type: x-www-form-urlencoded)

- Access parameters

```ruby
 #  URL "/clients?status=activated"
def index
    if params[:status] == "activated"
        @clients = Client.activated
    else
        @clients = Client.inactivated
    end
end
```

- Simple parameters

```
username=hacker&password=happy

params = {"username"=>"hacker","password"=>"happy"}
```

- Passing arrays

```
GET /index.html?user[]=Phrack&user[]=rulez

params {"user" => ["Phrack","rulez"]}

params[:user] = ["Prhack","rulez"]
```

- Passing a hash

```

GET /index.html?user[name]=hacker&user[password]=happy

params = {"user"=>{"name"=>"hacker","password"=>"happy"}}
```

- Passing a nill value

```
GET /index.html?user[name]

params = {"user"=>{"name"=>nill} }
```

## RoR Gotcha`s


#### method confusion

- You can confuse the intermediaries by using the _method parameter
- this request will be rendered as an PUT Request

```bash
curl -X POST http://somerailsapp/?_method=PUT --data 'somedata'
```

#### Request data in GET Requests

```bash
 curl -X GET http://somerailsapp/ -H "Content-type: application/json" \
  --data '{"a":"z"}'
```



# Sinatra


## ActiveRecord find_by methods

- ActiveRecord dynamicall translates find_by_parameter to find_by method, depending on the model of the table provided programmaticaly.

- find_by returns the first matching record if one exists.

- ActiveRecord::Base.find_by_{table_column_name}() uses an Mysql query which is case **insensitive** ,meaning that Admin could be evaled as admin.

- Mysql also ignores trailing spaces

```ruby
...
ActiveRecord::Base.configurations[db] = {
    ...
    :adapter => "mysql2",
    ...
}

class User < ActiveRecord::Base
    ActiveRecord::Base.establish_connection "db"
end

# create the table, but also ActiveRecord enumerates the structure of the table
# so find_by can be created accordingly
configure{
ActiveRecord::Base.establish_connection 'db'
unless ActiveRecord::Base.connection.table_exists?("users")
	ActiveRecord::Migration.class_eval |do|
		create_table "users" do |t|
			t.string :username
			t.string :password
		end
	end
end
}

# case insensitive search, as it is handled by mysql
@user = User.find_by_username('input')
...
# a later check , programmaticaly checks the user name
get '/signup/submit' do
    ...
    users= Users.all
    if users.select{|x| x.username === params[:username] }.size > 0
    erb :signup
    # or (safer but still vulnerable to trailing spaces) 
    #if users.select{|x| x.username.casecmp(params[:username]) == 0}.size > 0
    #erb :signup
...
```

# URI.open(target)

- `open-uri` 's  URI.open() method could execute shell commands in ruby versions before 3.3
- if target begins with a pipe symbol `|`, the variable is treates as shell command.

```ruby
URI.open(target).read
# taget = "|id"
```